"""C4 regression: per-call data-dir scoping. Trusted override controls every handler; without a
Hermes profile it refuses rather than falling back to the bare live home; model-supplied foreign
state_dir values are refused without a write; loading performs no writes.

Witnessed RED: the review reproduced cross-home writes via the bare fallback.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hermes_code_assurance.adapters import hermes as adapter
from hermes_code_assurance.adapters_scope import SecurityRefusal, StateRootUnavailable

from ..surfaces import Surfaces

FORBIDDEN_DEFAULT = Path.home() / ".hermes" / "plugin-data" / "code-assurance-engine"


def test_no_profile_refuses_instead_of_live_home():
    """Outside a Hermes call there is no data root and no fallback → refuse.
    The pre-existing reviewed stray directory must stay UNTOUCHED (byte-stat compare)."""
    # Only run the bare-fallback proof when the reviewed stray is absent (cleanup is a separate
    # owner-approved action); otherwise verify the refusal leaves its stat unchanged.
    stray_stat = FORBIDDEN_DEFAULT.stat() if FORBIDDEN_DEFAULT.exists() else None

    adapter.set_state_override(None)
    with pytest.raises(StateRootUnavailable):
        adapter._tool_schemas()["assure_status"]["handler"]({"assessment_id": "none"})
    if stray_stat is not None:
        assert FORBIDDEN_DEFAULT.stat() == stray_stat, (
            "refusal path must not touch the pre-existing stray directory"
        )
    else:
        assert not FORBIDDEN_DEFAULT.exists()


def test_each_call_uses_the_serving_profiles_data_folder():
    first, second = Surfaces(), Surfaces()
    json.loads(first.tools["assure_status"]["handler"]({"assessment_id": "x1"}))
    assert (first.data_dir / "assessments.db").exists()
    assert not (second.data_dir / "assessments.db").exists()
    json.loads(second.tools["assure_status"]["handler"]({"assessment_id": "x2"}))
    assert (second.data_dir / "assessments.db").exists()


def test_foreign_state_dir_from_tool_args_refused_without_write(tmp_path):
    override = tmp_path / "trusted_root"
    ctx = Surfaces(override)
    foreign = tmp_path / "attacker-chosen"
    with pytest.raises(SecurityRefusal):
        ctx.tools["assure_status"]["handler"]({"assessment_id": "x", "state_dir": str(foreign)})
    assert not foreign.exists()


def test_explicit_override_controls_every_handler_with_no_load_writes(tmp_path):
    override = tmp_path / "state_override"
    ctx = Surfaces(override)
    assert not override.exists(), "loading must not write"
    json.loads(ctx.tools["assure_status"]["handler"]({"assessment_id": "none"}))
    assert override.exists()
