"""`/assure` and `hermes assure` confine an explicit `--state-dir` exactly like the tools do.

Review (NousResearch/hermes-agent#151026, at 34d76729): an explicit `--state-dir` from the slash
command or the host CLI was used as-is, so anyone allowed to run `/assure` from a chat platform
could create the assessment database anywhere the Hermes user can write. The tools already
routed `state_dir` through `_resolve_state_dir()`; these surfaces now use the same ladder.

Witnessed RED at 34d76729: the foreign `--state-dir` received `assessments.db` from both surfaces.
"""

from __future__ import annotations

import json

import pytest

from hermes_code_assurance import cli

from ..helpers_git import committed_project
from ..surfaces import Surfaces


@pytest.fixture
def trusted(tmp_path):
    root = tmp_path / "trusted-root"
    ctx = Surfaces(root)
    return root, ctx.commands["assure"]["handler"], ctx.cli


def test_slash_refuses_foreign_state_dir_without_write(tmp_path, trusted):
    _, slash, _ = trusted
    repo = committed_project(tmp_path)
    foreign = tmp_path / "attacker-chosen"
    out = slash(f"inspect --repo {repo} --state-dir {foreign}")
    assert "SecurityRefusal" in out or "outside every permitted root" in out, out
    assert not foreign.exists()


def test_slash_refuses_traversal_out_of_root(tmp_path, trusted):
    root, slash, _ = trusted
    repo = committed_project(tmp_path)
    escape = root / ".." / "escaped"
    out = slash(f"inspect --repo {repo} --state-dir {escape}")
    assert "outside every permitted root" in out, out
    assert not (tmp_path / "escaped").exists()


def test_slash_accepts_state_dir_inside_trusted_root(tmp_path, trusted):
    root, slash, _ = trusted
    repo = committed_project(tmp_path)
    inside = root / "team-a"
    out = slash(f"inspect --repo {repo} --state-dir {inside}")
    assert json.loads(out)["assessment_id"]
    assert (inside / "assessments.db").exists()


def test_slash_default_still_uses_trusted_root(tmp_path, trusted):
    root, slash, _ = trusted
    repo = committed_project(tmp_path)
    out = slash(f"inspect --repo {repo}")
    assert json.loads(out)["assessment_id"]
    assert (root / "assessments.db").exists()


def test_host_cli_refuses_foreign_state_dir_without_write(tmp_path, trusted):
    _, _, run = trusted
    repo = committed_project(tmp_path)
    foreign = tmp_path / "attacker-chosen-cli"
    result = run("inspect", "--repo", str(repo), "--state-dir", str(foreign))
    assert result.status == 1
    assert "SecurityRefusal" in result.text, result.text
    assert not foreign.exists()


def test_host_cli_accepts_state_dir_inside_trusted_root(tmp_path, trusted):
    root, _, run = trusted
    repo = committed_project(tmp_path)
    inside = root / "cli-sub"
    result = run("inspect", "--repo", str(repo), "--state-dir", str(inside))
    assert result.status == 0, result.text
    assert (inside / "assessments.db").exists()


def test_standalone_cli_keeps_explicit_state_dir(tmp_path):
    """The standalone `assure` console script runs as the local user in their own shell: an
    explicit `--state-dir` is that user's own choice there and stays honoured."""
    repo = committed_project(tmp_path)
    chosen = tmp_path / "own-choice"
    out = cli.run(["inspect", "--repo", str(repo), "--state-dir", str(chosen)])
    assert json.loads(out)["assessment_id"]
    assert (chosen / "assessments.db").exists()
