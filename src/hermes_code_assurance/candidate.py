"""Frozen byte-level candidate reading through controlled git plumbing.

The reader never executes repository code: external diffs, textconv filters and fs monitors are
disabled per invocation, host/overlay git config is scrubbed via env, git is invoked as an argv
list (never a shell string), and only read-only plumbing commands are used (hooks cannot fire).
A repository whose own config defines a filter driver is refused before any git call that reads
the work tree, and neither `git status` nor the work-tree `git diff` descends into submodule work
trees. Git children start from a short env allowlist,
never the inherited Hermes environment. Ignored files and policy inputs (symlink/LFS) are
recorded as data, never executed.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .jsonio import canonical_json, sha256_hex

DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_FILE_BYTES = 2_000_000
GIT_TIMEOUT_SECONDS = 30

# A resolved commit identity: 40 hex (sha1) or 64 hex (sha256 object format).
_COMMIT_SHA = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class RefRefused(RuntimeError):
    """A supplied git ref is option-like, empty or not a commit: refuse before invoking git.

    Model-supplied refs (`base`/`head`) must never reach git as raw text. A leading `-` makes
    git parse the value as an OPTION — `--output=<path>` turns a read-only inventory into an
    arbitrary-path write. Refusal is the contract: no git call, no file, no state change.
    """


class UnsafeRepoConfig(RuntimeError):
    """The repository's own git config would make a read-only git call run a configured command.

    `git status` pipes tracked files through any `filter.<name>.clean`/`.process` driver that
    `.gitattributes` selects. A driver defined in the repo's config (local, worktree, or any file
    they `include`) is a command the inspect would execute, so the inspect refuses instead.
    """


# The only inherited names a git child may see. Everything else in the Hermes process (provider
# API keys, tokens, LD_*, inherited GIT_*) stays out of git's environment.
_GIT_ENV_PASSTHROUGH = ("PATH", "HOME", "LANG", "TMPDIR")
_GIT_ENV_PASSTHROUGH_WINDOWS = ("SYSTEMROOT", "TEMP", "TMP")


def scrubbed_git_env() -> dict[str, str]:
    """Allowlisted env for our git calls: a few inherited names plus fixed overrides.

    Built up from nothing, never filtered down from `os.environ`, so a secret in the host process
    cannot reach git. The overrides switch off host/global config (and with it every
    config-driven command source outside the repository) and the credential prompt.
    """
    names = _GIT_ENV_PASSTHROUGH
    if sys.platform == "win32":
        names = names + _GIT_ENV_PASSTHROUGH_WINDOWS
    env = {name: os.environ[name] for name in names if name in os.environ}
    env.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
    )
    return env


# Per-command fences: pager off, fsmonitor off, hooks pointed at nothing hookable.
_INVOKE_FENCES = [
    "--no-pager",
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
]


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class CandidateInventory:
    repo_root: str
    base: str | None
    head: str | None
    committed_changes: list[dict]
    dirty_tracked: list[dict]
    untracked: list[str]
    ignored: list[str]
    entries: list[dict]
    toolchain: dict
    limits: dict
    inventory_state: str  # "complete" | "partial"
    policy_notes: str
    snapshot_digest: str
    created_at: str

    def as_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class GitCandidateReader:
    """Reads the candidate and returns the frozen inventory. Trusted collector; project read-only."""

    max_files: int = DEFAULT_MAX_FILES
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES

    def _git(self, repo: Path, *args: str) -> bytes:
        argv = ["git", *_INVOKE_FENCES, *args]
        proc = subprocess.run(
            argv,
            check=False,
            cwd=str(repo),
            shell=False,  # type: ignore[arg-type]
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            env=scrubbed_git_env(),
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args[:3])} failed: {proc.stderr.decode()[:200]}")
        return proc.stdout

    def _refuse_filter_drivers(self, repo: Path) -> None:
        """Refuse when the repo's effective config defines any `filter.*` key.

        No scope flag on purpose: `--local` skips `include.path`/`includeIf` files, which can
        define a driver just as well. Host and global config are already `/dev/null` via the env,
        so what this reads is the repository's own config and everything it includes. Exit 1 is
        git's "no match"; anything else (unreadable config, git error) refuses too.
        """
        proc = subprocess.run(
            ["git", *_INVOKE_FENCES, "config", "--null", "--get-regexp", r"^filter\."],
            check=False,
            cwd=str(repo),
            shell=False,  # type: ignore[arg-type]
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            env=scrubbed_git_env(),
        )
        if proc.returncode == 1 and not proc.stdout:
            return
        if proc.returncode == 0:
            keys = sorted(
                {rec.split("\n", 1)[0] for rec in proc.stdout.decode(errors="replace").split("\x00")
                 if rec}
            )
            raise UnsafeRepoConfig(
                f"repository config defines git filter driver(s) {keys[:10]}: `git status` would "
                "run them on tracked files, so the read-only inspect refuses"
            )
        raise UnsafeRepoConfig(
            "could not confirm the repository config defines no git filter driver "
            f"(git config exit {proc.returncode}: {proc.stderr.decode(errors='replace')[:160]}); "
            "refusing"
        )

    def _git_status_porcelain(self, repo: Path) -> list[tuple[str, str, str]]:
        """(status, path, old_path|'') triples from porcelain v1 with untracked+ignored."""
        out = self._git(
            repo, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored",
            # Never run status inside a submodule work tree: its own config (and any filter
            # driver it defines) is invisible to the superproject check. A moved gitlink still
            # shows; dirt inside the submodule does not.
            "--ignore-submodules=dirty",
        ).decode("utf-8", errors="replace")
        rows: list[tuple[str, str, str]] = []
        tokens = out.split("\x00")
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if not tok:
                i += 1
                continue
            status, path = tok[:2], tok[3:].strip('"')
            old_path = ""
            if status[0] in ("R", "C") and i + 1 < len(tokens) and tokens[i + 1]:
                i += 1
                old_path = tokens[i].strip('"')
            rows.append((status, path, old_path))
            i += 1
        return rows

    def _resolve_commit(self, repo: Path, ref: str, field: str) -> str:
        """Resolve a model-supplied ref to a commit SHA, or refuse.

        Two gates, in order:
        1. an option-like (leading `-`) or empty value is refused outright — git would read it
           as an option rather than a revision;
        2. the value is resolved behind `--end-of-options` with a `^{commit}` suffix, so only a
           real commit passes and the caller only ever forwards a 40/64-hex SHA.

        `--end-of-options` before the revision is the same guard inside every downstream call;
        forwarding a hex SHA means the revision text can never be reinterpreted as an option.
        """
        if not isinstance(ref, str) or not ref or ref.startswith("-"):
            raise RefRefused(
                f"{field} ref {ref!r} is empty or option-like (leading '-'): refusing to pass "
                "a model-supplied value to git, which would read it as an option"
            )
        try:
            out = self._git(
                repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
            )
        except RuntimeError as exc:
            # A ref that git cannot verify is a refusal, not an internal error.
            raise RefRefused(
                f"{field} ref {ref!r} does not resolve to a commit in this repository: "
                f"refusing ({str(exc)[:160]})"
            ) from exc
        sha = out.decode("utf-8", errors="replace").strip()
        if not _COMMIT_SHA.match(sha):
            raise RefRefused(
                f"{field} ref {ref!r} did not resolve to a single commit (got {sha[:80]!r}): "
                "refusing"
            )
        return sha

    def _committed_changes(self, repo: Path, base: str, head: str | None) -> list[dict]:
        base_sha = self._resolve_commit(repo, base, "base")
        head_sha = self._resolve_commit(repo, head, "head") if head else None
        common = [
            "diff", "--name-status", "--no-ext-diff", "--no-textconv", "--find-renames",
            "-r", "-z",
            # With `base` alone this diffs against the WORK TREE, which (like status) would run
            # inside submodule work trees and their own filter drivers. The flag overrides any
            # repo-local `submodule.<name>.ignore` / `diff.ignoreSubmodules` setting.
            "--ignore-submodules=dirty",
        ]
        # Only resolved SHAs are forwarded, and they still sit behind --end-of-options so the
        # revision positions can never be parsed as options.
        refs = [base_sha, head_sha] if head_sha else [base_sha]
        out = self._git(repo, *common, "--end-of-options", *refs).decode(
            "utf-8", errors="replace"
        )
        tokens = [t for t in out.split("\x00") if t]
        changes: list[dict] = []
        i = 0
        while i < len(tokens):
            status = tokens[i]
            i += 1
            code = status[:1]
            if code in ("R", "C") and i + 2 <= len(tokens):
                old, new = tokens[i], tokens[i + 1]
                changes.append({"status": code, "path": new, "old_path": old})
                i += 2
                continue
            if i < len(tokens) and code in ("A", "D", "M", "T"):
                changes.append({"status": code, "path": tokens[i], "old_path": ""})
                i += 1
                continue
            break
        return changes

    def _toolchain_identity(self) -> dict:
        version = subprocess.run(
            ["git", "--version"], check=False, capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
            env=scrubbed_git_env(),
        ).stdout.decode(errors="replace").strip()
        return {"git": version or "unknown", "env": "unknown", "python": sys.version.split()[0]}

    def read(self, repo_root: os.PathLike | str, *, base: str | None, head: str | None):
        repo = Path(repo_root).resolve()
        partial = False
        if not (repo / ".git").exists():
            return self._read_plain_dir(repo, base, head)

        self._refuse_filter_drivers(repo)  # before any git call that reads the work tree
        committed = self._committed_changes(repo, base, head) if base else []
        status_rows = self._git_status_porcelain(repo)
        dirty = [{"status": s, "path": p} for s, p, _ in status_rows if s[0] not in "?!"]
        untracked = [p for s, p, _ in status_rows if s == "??"]
        ignored = [p for s, p, _ in status_rows if s == "!!"]

        listed = self._git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        files = [t for t in listed.decode("utf-8", errors="replace").split("\x00") if t]
        if len(files) > self.max_files:
            partial = True
        entries: list[dict] = []
        for rel in sorted(files)[: self.max_files]:
            path = repo / rel
            if os.path.islink(path):
                entries.append(
                    {"path": rel, "kind": "symlink", "mode": None, "size": None, "sha256": None,
                     "note": f"symlink -> {os.readlink(path)}"}
                )
                continue
            if not path.is_file():
                continue
            size = path.stat().st_size
            if size > self.max_file_bytes:
                entries.append(
                    {"path": rel, "kind": "file", "mode": None, "size": size, "sha256": None,
                     "note": "oversized-not-read"}
                )
                partial = True
                continue
            entries.append(
                {"path": rel, "kind": "file", "mode": None, "size": size,
                 "sha256": sha256_hex(path.read_bytes()), "note": ""}
            )

        notes = ["file cap exceeded"] if len(files) > self.max_files else []
        if any(e["kind"] == "symlink" for e in entries):
            notes.append("symlink recorded (target bytes not dereferenced)")
        if _detect_lfs_attributes(repo):
            notes.append("lfs-detected")
        identity_records = sorted(
            (e["path"], e["kind"], e["sha256"]) for e in entries if e["sha256"] is not None
        )
        return CandidateInventory(
            repo_root=str(repo),
            base=base,
            head=head,
            committed_changes=committed,
            dirty_tracked=dirty,
            untracked=untracked,
            ignored=ignored,
            entries=entries,
            toolchain=self._toolchain_identity(),
            limits={"max_files": self.max_files, "max_file_bytes": self.max_file_bytes},
            inventory_state="partial" if partial else "complete",
            policy_notes="; ".join(notes),
            snapshot_digest=sha256_hex(canonical_json(identity_records)),
            created_at=_utc_now(),
        )

    def _read_plain_dir(self, repo: Path, base: str | None, head: str | None):
        """Non-git scope: honest read-only walk; gitignore semantics are NOT applied.

        The `max_files` cap is enforced DURING the walk: once it is reached the walk stops
        descending and no further file bytes are read. Checking the cap only after a full walk
        lets an unbounded tree be hashed before the limit is noticed.
        """
        entries: list[dict] = []
        overshoot = False
        capped = False
        for root, dirs, names in os.walk(repo):
            if capped:
                break  # the cap is a walk-time bound: stop descending, read nothing further
            if ".git" in root.split(os.sep):
                continue
            for name in names:
                if len(entries) >= self.max_files:
                    capped = True
                    dirs.clear()
                    break
                rel = os.path.relpath(os.path.join(root, name), repo)
                path = repo / rel
                if os.path.islink(path):
                    entries.append(
                        {"path": rel, "kind": "symlink", "size": None, "sha256": None,
                         "mode": None, "note": f"symlink -> {os.readlink(path)}"}
                    )
                    continue
                st = path.lstat()
                if not stat.S_ISREG(st.st_mode):
                    # FIFO, socket or device node: never open it (a FIFO blocks read_bytes()
                    # forever, a device can stream without end). Recorded, not read.
                    entries.append(
                        {"path": rel, "kind": "special", "size": None, "sha256": None,
                         "mode": None, "note": "not a regular file (not read)"}
                    )
                    continue
                size = st.st_size
                if size > self.max_file_bytes:
                    entries.append(
                        {"path": rel, "kind": "file", "size": size, "sha256": None,
                         "mode": None, "note": "oversized-not-read"}
                    )
                    overshoot = True
                    continue
                entries.append(
                    {"path": rel, "kind": "file", "size": size,
                     "sha256": sha256_hex(path.read_bytes()), "mode": None, "note": ""}
                )
        entries.sort(key=lambda e: e["path"])
        overshoot = overshoot or capped
        note = "plain directory (gitignore semantics not applied: no repo)"
        if any(e["kind"] == "symlink" for e in entries):
            note += "; symlink recorded (target bytes not dereferenced)"
        if any(e["kind"] == "special" for e in entries):
            note += "; non-regular file recorded (not read)"
        records = sorted(
            (e["path"], e["kind"], e["sha256"]) for e in entries if e["sha256"] is not None
        )
        return CandidateInventory(
            repo_root=str(repo),
            base=base,
            head=head,
            committed_changes=[],
            dirty_tracked=[],
            untracked=[e["path"] for e in entries],
            ignored=[],
            entries=entries,
            toolchain=self._toolchain_identity(),
            limits={"max_files": self.max_files, "max_file_bytes": self.max_file_bytes},
            inventory_state="partial" if overshoot else "complete",
            policy_notes=note,
            snapshot_digest=sha256_hex(canonical_json(records)),
            created_at=_utc_now(),
        )


def _detect_lfs_attributes(repo: Path) -> bool:
    p = repo / ".gitattributes"
    if p.is_file() and not os.path.islink(p):
        try:
            text = p.read_text(errors="replace")[:20000]
        except OSError:
            return False
        return "filter=lfs" in text
    return False
