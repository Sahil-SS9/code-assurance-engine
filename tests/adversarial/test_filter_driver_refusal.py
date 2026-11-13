"""A repo-configured git filter driver must never run during an inspect.

Review (NousResearch/hermes-agent#151026, at 34d76729, recommended): `git status` honours a
repo-local `filter.<x>.clean`/`process` driver selected by `.gitattributes`, so a repository whose
local config defines one gets that command executed by a read-only inspect. The reader now
refuses when the repository's effective config (local, worktree and anything they `include`)
defines any `filter.*` key, and `git status` no longer descends into submodule work trees, whose
own config the superproject check cannot see.

Witnessed RED at 34d76729: each driver below ran and wrote its marker file.
"""

from __future__ import annotations

import sys

import pytest

from hermes_code_assurance.candidate import GitCandidateReader, UnsafeRepoConfig

from ..helpers_git import _git, committed_project

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell filter command")


def _arm_filter(repo, marker, *, config_file=None):
    (repo / ".gitattributes").write_text("*.py filter=evil\n")
    target = ["--file", str(config_file)] if config_file else []
    _git(repo, "config", *target, "filter.evil.clean", f"touch {marker}; cat")
    # Make a tracked file stat-dirty so status must re-hash it through the clean filter.
    calc = repo / "srcroot" / "calc.py"
    calc.write_text(calc.read_text() + "\n# dirty\n")


def test_local_filter_driver_is_refused_and_never_runs(tmp_path):
    repo = committed_project(tmp_path)
    marker = tmp_path / "filter-ran"
    _arm_filter(repo, marker)
    with pytest.raises(UnsafeRepoConfig, match="filter"):
        GitCandidateReader().read(repo, base=None, head=None)
    assert not marker.exists()


def test_filter_driver_via_include_path_is_refused(tmp_path):
    """`git config --local` skips include.path; the check must not."""
    repo = committed_project(tmp_path)
    marker = tmp_path / "included-filter-ran"
    included = tmp_path / "included.cfg"
    _arm_filter(repo, marker, config_file=included)
    _git(repo, "config", "include.path", str(included))
    with pytest.raises(UnsafeRepoConfig):
        GitCandidateReader().read(repo, base=None, head=None)
    assert not marker.exists()


def test_process_filter_is_refused(tmp_path):
    repo = committed_project(tmp_path)
    marker = tmp_path / "process-ran"
    (repo / ".gitattributes").write_text("*.py filter=lfsish\n")
    _git(repo, "config", "filter.lfsish.process", f"touch {marker}")
    with pytest.raises(UnsafeRepoConfig):
        GitCandidateReader().read(repo, base=None, head=None)
    assert not marker.exists()


@pytest.mark.parametrize(
    "override",
    [None, ("submodule.dep.ignore", "none"), ("diff.ignoreSubmodules", "none")],
    ids=["no-override", "submodule-ignore-none", "diff-ignoreSubmodules-none"],
)
@pytest.mark.parametrize("with_base", [False, True], ids=["status", "base-only-diff"])
def test_submodule_filter_driver_never_runs(tmp_path, with_base, override):
    """`base` without `head` diffs the commit against the WORK TREE, which (like status) would
    descend into the submodule and run its own filter driver. Independent review of 9c738350
    reproduced that path; both work-tree git calls now pass `--ignore-submodules=dirty`, and the
    command-line flag outranks a repo-local config that asks git to descend again."""
    (tmp_path / "subsrc").mkdir()
    (tmp_path / "super").mkdir()
    sub_src = committed_project(tmp_path / "subsrc")
    repo = committed_project(tmp_path / "super")
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub_src), "dep")
    _git(repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-qm", "sub")
    sub = repo / "dep"
    marker = tmp_path / "submodule-filter-ran"
    _arm_filter(sub, marker)
    if override:
        _git(repo, "config", *override)
    inv = GitCandidateReader().read(repo, base="HEAD" if with_base else None, head=None)
    assert inv.entries
    assert not marker.exists()


def test_repo_without_filters_still_inspects(tmp_path):
    repo = committed_project(tmp_path)
    (repo / ".gitattributes").write_text("*.bin binary\n")
    inv = GitCandidateReader().read(repo, base="HEAD~1", head="HEAD")
    assert inv.committed_changes
