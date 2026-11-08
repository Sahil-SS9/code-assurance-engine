"""Option-injection refusal for model-supplied git refs (CT option-injection).

`assure_inspect` takes model-supplied `base`/`head`. Before the fix they were concatenated
straight into `git diff <common flags> <refs>` with no end-of-options marker, so a value
starting with `-` was parsed by git as an OPTION. `base="--output=<path>"` made git write its
diff output to any user-writable path the caller could reach — a read-only inventory tool
silently writing outside its boundary.

Fix contract (both layers, defence in depth):
  1. refuse an option-like (leading `-`) or empty ref BEFORE any git invocation;
  2. resolve every accepted ref to a commit SHA behind `--end-of-options` and pass ONLY the
     SHA to `git diff`, which itself carries `--end-of-options` before the revisions.

Witnessed RED: on the unfixed reader the `--output=` probe below creates the target file and
returns inventory `committed_changes` instead of refusing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from hermes_code_assurance.candidate import GitCandidateReader, RefRefused
from tests.helpers_git import _git

# A dash-leading value that git reads as "write the diff here".
WRITE_OPTION = "--output={target}"


def _two_commit_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a.py").write_text("x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.email=t@e.test", "-c", "user.name=t", "commit", "-qm", "base")
    (repo / "a.py").write_text("x = 2\n")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.email=t@e.test", "-c", "user.name=t", "commit", "-qm", "head")
    return repo


@pytest.mark.parametrize("field", ["base", "head"])
def test_dash_leading_ref_is_refused_and_no_file_written(tmp_path, field):
    repo = _two_commit_repo(tmp_path)
    target = tmp_path / "pwned.out"
    assert not target.exists()
    reader = GitCandidateReader()
    kwargs = {"base": WRITE_OPTION.format(target=target), "head": None}
    if field == "head":
        kwargs = {"base": "HEAD~1", "head": WRITE_OPTION.format(target=target)}

    with pytest.raises(RefRefused):
        reader.read(repo, **kwargs)

    assert not target.exists(), "a refused ref must not let git write the option target"


@pytest.mark.parametrize("bad", ["-p", "--no-index", "--", "-", "-o/tmp/x"])
def test_option_like_refs_refused(tmp_path, bad):
    repo = _two_commit_repo(tmp_path)
    reader = GitCandidateReader()
    with pytest.raises(RefRefused):
        reader.read(repo, base=bad, head=None)
    with pytest.raises(RefRefused):
        reader.read(repo, base="HEAD~1", head=bad)


@pytest.mark.parametrize("bad", ["", None, 0])
def test_empty_or_non_string_ref_refused_by_the_resolver(tmp_path, bad):
    """`read()` treats a falsy base as 'no base'; the resolver itself still refuses it."""
    repo = _two_commit_repo(tmp_path)
    with pytest.raises(RefRefused):
        GitCandidateReader()._resolve_commit(repo, bad, "base")


def test_refs_are_resolved_to_shas_before_the_diff(monkeypatch, tmp_path):
    """The diff command must receive hex SHAs behind --end-of-options, never raw ref text."""
    repo = _two_commit_repo(tmp_path)
    reader = GitCandidateReader()
    seen: list[tuple[str, ...]] = []
    real_git = reader._git

    def spy(r, *args):
        seen.append(args)
        return real_git(r, *args)

    monkeypatch.setattr(reader, "_git", spy)
    inv = reader.read(repo, base="HEAD~1", head="HEAD")
    assert [c["path"] for c in inv.committed_changes] == ["a.py"]

    diffs = [a for a in seen if a and a[0] == "diff"]
    assert diffs, "the diff path was never exercised"
    for args in diffs:
        assert "--end-of-options" in args
        refs = args[args.index("--end-of-options") + 1:]
        assert refs, "the diff must carry revisions after --end-of-options"
        for ref in refs:
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), (
                f"expected a resolved 40-hex sha, got {ref!r}"
            )

    # Every ref-taking call resolves through rev-parse with the same marker.
    resolves = [a for a in seen if a and a[0] == "rev-parse"]
    assert len(resolves) == 2
    for args in resolves:
        assert "--verify" in args and "--end-of-options" in args


def test_valid_refs_still_work(tmp_path):
    """Negative control: the refusal must not break ordinary refs, SHAs, tags or short names."""
    repo = _two_commit_repo(tmp_path)
    reader = GitCandidateReader()
    sha = _git(repo, "rev-parse", "HEAD~1").stdout.strip()
    short = _git(repo, "rev-parse", "--short", "HEAD~1").stdout.strip()
    _git(repo, "tag", "base-tag", "HEAD~1")

    for base, head in (("HEAD~1", "HEAD"), (sha, "HEAD"), ("base-tag", "HEAD"), (short, None)):
        inv = reader.read(repo, base=base, head=head)
        assert [c["path"] for c in inv.committed_changes] == ["a.py"], (base, head)


def test_unresolvable_ref_refused_without_writing(tmp_path):
    repo = _two_commit_repo(tmp_path)
    reader = GitCandidateReader()
    marker = tmp_path / "never.out"
    with pytest.raises(RefRefused):
        reader.read(repo, base=f"no-such-ref-{marker.name}", head=None)
    assert not marker.exists()
