"""Regression: a detected failure must read as FINDINGS_PRESENT, not as missing evidence.

Found on a real repo (M2/CT21 trial, hermes-walkie-talkie PR #5). Two seeded defects produced
trusted receipts with honest counts (collected 8, passed 6, failed 2) and owner provenance, yet the
verdict was INCOMPLETE with the required check listed as missing. Cause: verify returned UNKNOWN for
any nonzero exit before it read the parsed failure counts, so the check was never "seen passed" and
was reported as absent evidence — making a broken candidate indistinguishable from an unmeasured one.

Honesty is preserved by scope: a nonzero exit with no parsed failures stays a visible gap (the check
declares fewer failures than the process reported), and zero-collection / discrepancy cases are
untouched.

Witnessed RED before the fix: both tests below report INCOMPLETE/UNKNOWN.
"""

from __future__ import annotations


def _store(tmp_path):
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
    store.set_state(aid, "APPROVED", old_state=store.get_assessment(aid)["state"])
    store.set_state(aid, "RUNNING", old_state="APPROVED")
    return service, store, state, aid, contract


def _receipt(contract, assessment, *, xml, exit_code):
    from hermes_code_assurance import evidence
    from tests.green_helpers import build_clean_receipt

    parser = evidence.parser_of(xml, "junit-xml")
    receipt = build_clean_receipt(parser=parser, exit_code=exit_code, contract=contract)
    receipt["candidate_digest"] = assessment["payload"]["inventory_digest"]
    receipt["receipt_id"] = evidence.receipt_id(receipt)
    return receipt


_FAILING_XML = (
    '<testsuite tests="8" failures="2" errors="0">'
    + "".join(f'<testcase name="ok{i}"/>' for i in range(6))
    + "".join(f'<testcase name="bad{i}"><failure message="x"/></testcase>' for i in range(2))
    + "</testsuite>"
)


def test_parsed_failures_with_nonzero_exit_are_findings_present(tmp_path):
    service, store, state, aid, contract = _store(tmp_path)
    assessment = store.get_assessment(aid)
    assert assessment is not None
    # A real failing suite exits nonzero; the parsed counts say exactly what failed.
    store.append_receipt(aid, _receipt(contract, assessment, xml=_FAILING_XML, exit_code=1))

    out = service.verify(state, aid, caller="cli:root")

    assert out["overall_status"] == "FINDINGS_PRESENT", out
    assert out["missing_required"] == [], out
    assert out["verification"][0]["status"] == "FAILED", out
    assert store.get_assessment(aid)["state"] == "ASSESSED"


def test_nonzero_exit_without_parsed_failures_stays_a_gap(tmp_path):
    service, store, state, aid, contract = _store(tmp_path)
    assessment = store.get_assessment(aid)
    assert assessment is not None
    # Exit 1 but the parser counted no failures: the harness, not the tests, disagrees with the exit.
    store.append_receipt(
        aid,
        _receipt(
            contract,
            assessment,
            xml='<testsuite tests="8" failures="0" errors="0">'
                + "".join(f'<testcase name="ok{i}"/>' for i in range(8))
                + "</testsuite>",
            exit_code=1,
        ),
    )

    out = service.verify(state, aid, caller="cli:root")

    assert out["overall_status"] == "INCOMPLETE", out
    assert out["missing_required"] == ["unit-evidence"], out
    assert out["verification"][0]["status"] == "UNKNOWN", out
    assert any("nonzero process exit" in n for n in out["verification"][0]["notes"]), out
