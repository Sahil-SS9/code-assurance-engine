"""Regression: every state `verify` accepts must also be finalisable as ASSESSED.

`verify_assessment` accepts CONTRACT_REVIEW_REQUIRED / APPROVED / AUTHORITY_REQUIRED /
EXECUTION_UNAVAILABLE / RUNNING / INTERRUPTED / BUDGET_STOPPED / FAILED, and `report` has labels for
them. Four of those had an ASSESSED edge; INTERRUPTED, BUDGET_STOPPED and FAILED did not, so verify
raised IllegalTransition and an attempt that produced no trusted result could never be finalised or
reported — the engine's own honesty path was a dead end.

Witnessed RED before the fix: IllegalTransition: 'INTERRUPTED' -> 'ASSESSED'.
"""

from __future__ import annotations

import pytest


def _store_in_state(tmp_path, state_name):
    from hermes_code_assurance import service
    from hermes_code_assurance.contracts import parse_contract
    from hermes_code_assurance.store import AssessmentStore
    from tests.green_helpers import build_contract

    state = tmp_path / "state"
    candidate = tmp_path / "candidate"
    candidate.mkdir(parents=True)
    (candidate / "calc.py").write_text("x = 1\n")
    inspected = service.inspect_candidate(state, str(candidate))
    aid = inspected["assessment_id"]
    contract = parse_contract(build_contract().to_dict())
    service.plan_checks(state, contract.to_dict(), aid)

    store = AssessmentStore(state / "assessments.db")
    store.initialize()
    current = store.get_assessment(aid)["state"]
    for step in ("APPROVED", "RUNNING", state_name):
        store.set_state(aid, step, old_state=current)
        current = step
    return service, store, state, aid, contract


def _untrusted_receipt(contract, assessment):
    """A receipt as an attempt leaving no trusted result writes it: honest counts, no verdict."""
    from hermes_code_assurance import evidence
    from tests.green_helpers import build_clean_receipt

    parser = evidence.parser_of(
        '<testsuite tests="0" failures="0" errors="0"></testsuite>', "junit-xml"
    )
    receipt = build_clean_receipt(parser=parser, exit_code=4, contract=contract)
    receipt["status"] = "UNKNOWN"
    receipt["observation_origin"] = None
    receipt["candidate_digest"] = assessment["payload"]["inventory_digest"]
    receipt["receipt_id"] = evidence.receipt_id(receipt)
    return receipt


@pytest.mark.parametrize("state_name", ["INTERRUPTED", "BUDGET_STOPPED", "FAILED"])
def test_no_evidence_attempt_verifies_as_incomplete(tmp_path, state_name):
    service, store, state, aid, contract = _store_in_state(tmp_path, state_name)
    assessment = store.get_assessment(aid)
    assert assessment is not None
    store.append_receipt(aid, _untrusted_receipt(contract, assessment))

    out = service.verify(state, aid, caller="cli:root")

    assert out["overall_status"] == "INCOMPLETE", out
    assert out["missing_required"] == ["unit-evidence"], out
    assert store.get_assessment(aid)["state"] == "ASSESSED"
    assert out["receipts_count"] == 1


def test_interrupted_attempt_is_idempotent_on_reverify(tmp_path):
    service, store, state, aid, contract = _store_in_state(tmp_path, "INTERRUPTED")
    assessment = store.get_assessment(aid)
    assert assessment is not None
    store.append_receipt(aid, _untrusted_receipt(contract, assessment))

    first = service.verify(state, aid, caller="cli:root")
    again = service.verify(state, aid, caller="cli:root")

    assert again.get("idempotent") is True, again
    assert again["overall_status"] == first["overall_status"] == "INCOMPLETE"
