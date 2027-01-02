"""Adapter tests through the SDK's test host: surface parity and tool schemas.

Witnessed RED: adapters/cli/service modules do not exist yet.
"""

from __future__ import annotations

import json
from pathlib import Path

from hermes_code_assurance.adapters import hermes as adapter

from ..surfaces import Surfaces

PLUGIN_ROOT = Path(__file__).resolve().parents[2]


def _declared(kind):
    return [item for item in adapter.plugin.extensions if type(item).__name__ == kind]


def test_tool_names_and_schemas_registered():
    ctx = Surfaces()
    expected = {"assure_inspect", "assure_plan_checks", "assure_status", "assure_verify",
                "assure_report", "assure_run"}
    assert set(ctx.tools) == expected
    for name in expected:
        schema = ctx.tools[name]["schema"]
        # Hermes tool objects are {"name", "description", "parameters"}; a bare JSON Schema here
        # reaches the model with an empty parameters object (see test_adapter_host_contract.py).
        assert set(schema) == {"name", "description", "parameters"}, (name, sorted(schema))
        assert schema["name"] == name
        assert schema["parameters"]["type"] == "object"
        assert ctx.tools[name]["toolset"] == "code-assurance"
    assert [command.name for command in _declared("SlashCommand")] == ["assure"]


def test_the_usage_skill_is_declared_from_a_shipped_file():
    (skill,) = _declared("Skill")
    assert skill.name == "assure"
    assert (PLUGIN_ROOT / skill.path).is_file()


def test_assure_run_tool_is_gated_and_honest(tmp_path):
    import subprocess

    repo = tmp_path / "repoX"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "calc.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.email=t@e.test", "-c", "user.name=t", "commit", "-qm", "c1"],
        cwd=repo, check=True, capture_output=True,
    )

    ctx = Surfaces(tmp_path)
    from tests.green_helpers import build_contract

    contract = build_contract()
    inspected = json.loads(ctx.tools["assure_inspect"]["handler"](
        {"repo": str(repo), "state_dir": str(tmp_path)}
    ))
    json.loads(ctx.tools["assure_plan_checks"]["handler"](
        {"contract": contract.to_dict(), "state_dir": str(tmp_path),
         "assessment_id": inspected["assessment_id"]}
    ))
    json.loads(ctx.tools["assure_run"]["handler"](
        {"assessment_id": inspected["assessment_id"], "repo": str(repo), "state_dir": str(tmp_path)}
    ))
    out = json.loads(ctx.tools["assure_run"]["handler"](
        {"assessment_id": inspected["assessment_id"], "repo": str(repo), "state_dir": str(tmp_path)}
    ))
    assert out["status"] == "NOT_APPROVED"
    assert "APPROVED" in out["detail"]
    assert out.get("receipts_unchanged") is True


def test_inspect_tool_flows_end_to_end(tmp_path):
    import subprocess

    repo = tmp_path / "repo0"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)
    (repo / "calc.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.email=t@e.test", "-c", "user.name=t", "commit", "-qm", "c1"],
        cwd=repo, check=True, capture_output=True,
    )
    (repo / "next.py").write_text("y = 2\n")

    ctx = Surfaces(tmp_path)
    out = json.loads(ctx.tools["assure_inspect"]["handler"]({"repo": str(repo)}))
    assert out["assessment_id"]
    assert out["inventory_state"] == "complete"
    assert "next.py" in out["untracked"]
    assert ctx.commands["assure"]  # slash surface present
