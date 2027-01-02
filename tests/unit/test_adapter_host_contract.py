"""Host-surface contract tests for the reviewed Hermes adapter defects.

Fix 2 — tool schemas. Hermes consumers read ``fn.get("parameters")`` / ``fn.get("name")`` from
each tool object and fall back to an EMPTY parameters object when the key is absent
(``agent/auxiliary_client.py``, ``tools/schema_sanitizer.py``, ``tools/tool_search.py``). The
adapter used to hand the host a BARE JSON Schema, so all six tools reached the model with no
name, no description and no arguments. Each tool must carry
``{"name", "description", "parameters": {...}}``.

Fix 3 — `hermes assure`. The subcommand once had no arguments and no handler at all. Every
subcommand of the shared tree must be declared with its arguments and dispatch through ``cli``.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from hermes_code_assurance import cli
from hermes_code_assurance.adapters import hermes as adapter

from ..surfaces import Surfaces

TOOLS = (
    "assure_inspect",
    "assure_plan_checks",
    "assure_status",
    "assure_verify",
    "assure_report",
    "assure_run",
)


@pytest.fixture
def ctx():
    return Surfaces()


# ── Fix 2: tool schemas ────────────────────────────────────────────────────────
def test_every_tool_schema_carries_name_description_and_parameters(ctx):
    assert set(TOOLS) <= set(ctx.tools)
    for name in TOOLS:
        schema = ctx.tools[name]["schema"]
        assert set(schema) == {"name", "description", "parameters"}, (name, sorted(schema))
        assert schema["name"] == name, f"{name} must declare its own name"
        assert isinstance(schema["description"], str) and schema["description"].strip(), name
        params = schema["parameters"]
        assert isinstance(params, dict) and params, (name, params)
        assert params.get("type") == "object", (name, params.get("type"))
        assert isinstance(params.get("properties"), dict) and params["properties"], name
        # The review's specific symptom: no arguments reached the model.
        assert ctx.tools[name]["handler"] is not None


def test_tool_parameters_preserve_required_fields(ctx):
    assert ctx.tools["assure_inspect"]["schema"]["parameters"]["required"] == ["repo"]
    assert set(ctx.tools["assure_inspect"]["schema"]["parameters"]["properties"]) >= {
        "repo",
        "state_dir",
        "base",
        "head",
    }
    assert "assessment_id" in ctx.tools["assure_status"]["schema"]["parameters"]["properties"]


def test_the_model_sees_the_declared_description(ctx):
    schemas = adapter._tool_schemas()
    for name in TOOLS:
        assert ctx.tools[name]["schema"]["description"] == schemas[name]["schema"]["description"]


def test_inspect_tool_refuses_dash_leading_ref(tmp_path):
    """The refusal must surface through the tool handler, not raise into the host turn."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)

    state = tmp_path / "state"
    state.mkdir()
    c = Surfaces(state)  # the trusted override
    try:
        target = tmp_path / "pwned.out"
        out = json.loads(
            c.tools["assure_inspect"]["handler"](
                {"repo": str(repo), "base": f"--output={target}"}
            )
        )
        assert out["refused"] is True
        assert "RefRefused" in out["error"]
        assert not target.exists()
    finally:
        adapter.set_state_override(None)


# ── Fix 3: `hermes assure` CLI wiring ─────────────────────────────────────────
@pytest.mark.parametrize(
    "argv",
    [
        ["inspect", "--repo", "/tmp/r", "--base", "a", "--head", "b"],
        ["plan", "--contract-json", "-"],
        ["approve", "--assessment", "a", "--owner-keys", "k", "--owner-request", "r",
         "--owner-signature", "s"],
        ["run", "--assessment", "a"],
        ["status", "--assessment", "a", "--state-dir", "/tmp/x"],
        ["verify", "--assessment", "a"],
        ["report", "--assessment", "a", "--fmt", "json"],
        ["report", "--assessment", "a"],
    ],
)
def test_each_subcommand_passes_the_shared_trees_namespace(ctx, monkeypatch, argv):
    seen = []
    monkeypatch.setattr(cli, "dispatch", lambda args, **kwargs: seen.append(args) or "ok")
    result = ctx.cli(*argv)
    assert (result.status, result.text) == (0, "ok")
    assert vars(seen[0]) == vars(cli.build_parser().parse_args(argv))


def test_assure_without_a_subcommand_is_a_usage_error(ctx):
    result = ctx.cli()
    assert result.status == 2
    assert "subcommand" in result.text and "inspect" in result.text


def test_a_missing_required_option_is_named(ctx):
    result = ctx.cli("status")
    assert result.status == 2
    assert "--assessment" in result.text


def test_cli_handler_dispatches_through_cli_run(tmp_path):
    """End-to-end: `hermes assure inspect ...` must reach the shared service path."""
    trusted_root = tmp_path / "trusted-root"
    c = Surfaces(trusted_root)

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)

    # An explicit --state-dir must sit inside a permitted root (review of 34d76729 on #151026);
    # a foreign one is refused, see tests/unit/test_state_dir_confinement.py.
    state = trusted_root / "state"
    state.mkdir(parents=True)
    assert c.cli("inspect", "--repo", str(repo), "--state-dir", str(state)).status == 0
    assert list(state.iterdir()), "the handler must have created assessment state"


def test_cli_handler_reports_refusal_as_error_code(tmp_path):
    trusted_root = tmp_path / "trusted-root"
    c = Surfaces(trusted_root)

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)

    # An explicit --state-dir must sit inside a permitted root (review of 34d76729 on #151026);
    # a foreign one is refused, see tests/unit/test_state_dir_confinement.py.
    state = trusted_root / "state"
    state.mkdir(parents=True)
    result = c.cli("inspect", "--repo", str(repo), "--base=--output=/tmp/nope", "--state-dir", str(state))
    assert result.status == 1
    assert "RefRefused" in result.text


# ── Recommended hardening: max_files during the walk ─────────────────────────
def test_plain_dir_cap_is_enforced_during_the_walk(tmp_path, monkeypatch):
    """The cap must bound the WALK, not be checked after a full traversal."""
    import pathlib

    plain = tmp_path / "plain"
    plain.mkdir()
    total = 30
    for i in range(total):
        (plain / f"f{i:03d}.txt").write_text(f"{i}\n")

    from hermes_code_assurance.candidate import GitCandidateReader

    cap = 5
    reader = GitCandidateReader(max_files=cap)

    reads: list[str] = []
    real_read_bytes = pathlib.Path.read_bytes

    def counting_read_bytes(self):
        reads.append(str(self))
        return real_read_bytes(self)

    monkeypatch.setattr(pathlib.Path, "read_bytes", counting_read_bytes)
    try:
        inv = reader.read(plain, base=None, head=None)
    finally:
        monkeypatch.setattr(pathlib.Path, "read_bytes", real_read_bytes)

    assert len(inv.entries) == cap, f"walk must stop at the cap, got {len(inv.entries)}"
    assert len(reads) == cap, f"read past the cap: {len(reads)} of {total} files read"
    assert inv.inventory_state == "partial"
    assert inv.limits["max_files"] == cap
