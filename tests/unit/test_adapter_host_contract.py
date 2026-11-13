"""Host-surface contract tests for the reviewed Hermes adapter defects.

Fix 2 — tool schemas. Hermes consumers read ``fn.get("parameters")`` / ``fn.get("name")`` from
each tool object and fall back to an EMPTY parameters object when the key is absent
(``agent/auxiliary_client.py``, ``tools/schema_sanitizer.py``, ``tools/tool_search.py``). The
adapter used to hand the host a BARE JSON Schema, so all six tools reached the model with no
name, no description and no arguments. Each registration must now carry
``{"name", "description", "parameters": {...}}``.

Fix 3 — `hermes assure`. ``_cli_setup`` ignored the subparser the host gives it and returned a
fresh standalone parser, and ``handler_fn`` was ``None``, so the subcommand had no arguments and
no handler at all. The setup fn must register the subcommand tree on the GIVEN subparser and the
registration must pass a handler that dispatches through ``cli``.

Witnessed RED: on the unfixed adapter every assertion about ``parameters``/``name`` fails, the
host subparser stays empty, and ``handler_fn`` is ``None``.
"""

from __future__ import annotations

import argparse
import json
import subprocess

import pytest

from hermes_code_assurance.adapters.hermes import _cli_setup, register_plugin

TOOLS = (
    "assure_inspect",
    "assure_plan_checks",
    "assure_status",
    "assure_verify",
    "assure_report",
    "assure_run",
)


class FakeCtx:
    def __init__(self):
        self.tools = {}
        self.commands = {}
        self.cli_commands = {}
        self.skills = []

    def register_tool(self, name, toolset, schema, handler, **kwargs):
        self.tools[name] = {"schema": schema, "handler": handler, "toolset": toolset, **kwargs}

    def register_command(self, name, handler, **kwargs):
        self.commands[name] = {"handler": handler, **kwargs}

    def register_cli_command(self, name, **kwargs):
        self.cli_commands[name] = kwargs

    def register_skill(self, name, path, **kwargs):
        self.skills.append((name, str(path)))


@pytest.fixture
def ctx():
    c = FakeCtx()
    register_plugin(c)
    return c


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


def test_registration_description_matches_schema_description(ctx):
    for name in TOOLS:
        assert ctx.tools[name]["description"] == ctx.tools[name]["schema"]["description"]


def test_inspect_tool_refuses_dash_leading_ref(tmp_path):
    """The refusal must surface through the tool handler, not raise into the host turn."""
    from hermes_code_assurance.adapters.hermes import set_state_override

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)

    state = tmp_path / "state"
    state.mkdir()
    c = FakeCtx()
    register_plugin(c, state)  # register_plugin records the trusted override it is given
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
        set_state_override(None)


# ── Fix 3: `hermes assure` CLI wiring ─────────────────────────────────────────
def test_cli_setup_registers_subcommands_on_the_given_subparser():
    host_parser = argparse.ArgumentParser(prog="hermes")
    subparsers = host_parser.add_subparsers(dest="command")
    given = subparsers.add_parser("assure")

    returned = _cli_setup(given)

    # It must configure the parser it was handed, not conjure a standalone one.
    assert returned is given
    args = host_parser.parse_args(
        ["assure", "status", "--assessment", "a1", "--state-dir", "/tmp/x"]
    )
    assert args.command == "assure"
    assert args.subcommand == "status"
    assert args.assessment == "a1"
    assert args.state_dir == "/tmp/x"


def test_cli_setup_exposes_the_full_subcommand_tree():
    host_parser = argparse.ArgumentParser(prog="hermes")
    subparsers = host_parser.add_subparsers(dest="command")
    given = subparsers.add_parser("assure")
    _cli_setup(given)

    for argv, expected in (
        (["inspect", "--repo", "/tmp/r"], "inspect"),
        (["plan", "--contract-json", "-"], "plan"),
        (["approve", "--assessment", "a", "--owner-keys", "k", "--owner-request", "r",
          "--owner-signature", "s"], "approve"),
        (["run", "--assessment", "a"], "run"),
        (["status", "--assessment", "a"], "status"),
        (["verify", "--assessment", "a"], "verify"),
        (["report", "--assessment", "a", "--fmt", "json"], "report"),
    ):
        assert host_parser.parse_args(["assure", *argv]).subcommand == expected


def test_cli_registration_passes_a_real_handler(ctx):
    entry = ctx.cli_commands["assure"]
    assert entry.get("setup_fn") is _cli_setup
    assert entry.get("handler_fn") is not None, "handler_fn=None leaves `hermes assure` dead"
    assert callable(entry["handler_fn"])


def test_cli_handler_dispatches_through_cli_run(tmp_path):
    """End-to-end: `hermes assure inspect ...` must reach the shared service path."""
    host_parser = argparse.ArgumentParser(prog="hermes")
    subparsers = host_parser.add_subparsers(dest="command")
    given = subparsers.add_parser("assure")
    _cli_setup(given)
    c = FakeCtx()
    trusted_root = tmp_path / "trusted-root"
    register_plugin(c, state_dir=trusted_root)
    handler_fn = c.cli_commands["assure"]["handler_fn"]

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)

    # An explicit --state-dir must sit inside a permitted root (review of 34d76729 on #151026);
    # a foreign one is refused, see tests/unit/test_state_dir_confinement.py.
    state = trusted_root / "state"
    state.mkdir(parents=True)
    args = host_parser.parse_args(
        ["assure", "inspect", "--repo", str(repo), "--state-dir", str(state)]
    )
    rc = handler_fn(args)
    assert rc == 0
    assert list(state.iterdir()), "the handler must have created assessment state"


def test_cli_handler_reports_refusal_as_error_code(tmp_path):
    host_parser = argparse.ArgumentParser(prog="hermes")
    subparsers = host_parser.add_subparsers(dest="command")
    given = subparsers.add_parser("assure")
    _cli_setup(given)
    c = FakeCtx()
    trusted_root = tmp_path / "trusted-root"
    register_plugin(c, state_dir=trusted_root)
    handler_fn = c.cli_commands["assure"]["handler_fn"]

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)

    # An explicit --state-dir must sit inside a permitted root (review of 34d76729 on #151026);
    # a foreign one is refused, see tests/unit/test_state_dir_confinement.py.
    state = trusted_root / "state"
    state.mkdir(parents=True)
    args = host_parser.parse_args(
        ["assure", "inspect", "--repo", str(repo), "--base=--output=/tmp/nope",
         "--state-dir", str(state)]
    )
    assert handler_fn(args) == 1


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
