"""git children get an allowlisted environment, never the inherited Hermes environment.

Review (NousResearch/hermes-agent#151026, at 34d76729): `scrubbed_git_env()` started from
`os.environ` and dropped only `GIT_*`, so every provider API key in the Hermes process reached
each git call the candidate reader made.

Witnessed RED at 34d76729: the planted secret reached both `scrubbed_git_env()` and the real git
child spawned by an inspect.
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from hermes_code_assurance.candidate import GitCandidateReader, scrubbed_git_env

from ..helpers_git import committed_project

SECRET_NAMES = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HERMES_TEST_PROVIDER_TOKEN")
OVERRIDES = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "LC_ALL": "C",
}
PASSTHROUGH = {"PATH", "HOME", "LANG", "TMPDIR", "SYSTEMROOT", "TEMP", "TMP"}


def _plant(monkeypatch):
    for name in SECRET_NAMES:
        monkeypatch.setenv(name, f"sk-planted-{name.lower()}")
    monkeypatch.setenv("GIT_DIR", "/nonexistent-attacker-gitdir")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.fsmonitor'='touch /tmp/pwned'")
    return SECRET_NAMES


@pytest.fixture
def planted_secrets(monkeypatch):
    return _plant(monkeypatch)


def test_env_is_allowlist_plus_fixed_overrides(planted_secrets):
    env = scrubbed_git_env()
    for name in planted_secrets:
        assert name not in env, name
    assert set(env) <= PASSTHROUGH | set(OVERRIDES), sorted(set(env) - PASSTHROUGH - set(OVERRIDES))
    for key, value in OVERRIDES.items():
        assert env[key] == value, key
    # Inherited GIT_* never survive (only our own fixed overrides are present).
    assert "GIT_DIR" not in env
    assert "GIT_CONFIG_PARAMETERS" not in env
    assert env.get("PATH") == os.environ.get("PATH")


def test_env_never_carries_arbitrary_inherited_names(monkeypatch):
    monkeypatch.setenv("SOME_UNRELATED_VAR", "1")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    env = scrubbed_git_env()
    assert "SOME_UNRELATED_VAR" not in env
    assert "LD_PRELOAD" not in env


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell wrapper")
def test_real_git_child_receives_no_secret(tmp_path, monkeypatch):
    """Boundary proof: a git shim on PATH records the env it is actually started with."""
    real_git = shutil.which("git")
    assert real_git, "git is required"
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()
    dump = tmp_path / "git-child-env.txt"
    shim = shim_dir / "git"
    shim.write_text(f'#!/bin/sh\nenv >> "{dump}"\nexec "{real_git}" "$@"\n')
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    repo = committed_project(tmp_path)  # fixture repo built before the secrets are planted
    planted_secrets = _plant(monkeypatch)
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ['PATH']}")

    inv = GitCandidateReader().read(repo, base="HEAD~1", head="HEAD")

    assert inv.committed_changes, "the inspect must still work under the allowlisted env"
    recorded = Path(dump).read_text()
    assert recorded, "the shim must have been invoked"
    for name in planted_secrets:
        assert f"{name}=" not in recorded, name
    assert "sk-planted-" not in recorded
    assert "GIT_DIR=" not in recorded
