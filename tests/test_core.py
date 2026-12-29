"""Gate API, exit-code precedence, findings, redaction, receipts, schemas."""
import json
import pytest

from verigate import core


def test_gate_api_version_frozen():
    assert core.GATE_API == "1.0"
    assert set(core.Status) >= {core.Status.PASS, core.Status.FAIL, core.Status.DISPUTE,
                                core.Status.ATTEST, core.Status.INCONCLUSIVE, core.Status.SKIPPED}


def test_exit_code_precedence():
    S = core.Status
    assert core.exit_code([S.PASS, S.SKIPPED]) == 0
    assert core.exit_code([S.PASS, S.INCONCLUSIVE]) == 3
    assert core.exit_code([S.PASS, S.INCONCLUSIVE, S.FAIL]) == 1
    assert core.exit_code([S.FAIL, S.INCONCLUSIVE, S.DISPUTE]) == 2
    assert core.exit_code([S.ATTEST]) == 1  # unanswered attestation counts as high finding
    assert core.exit_code([]) == 0


def test_fingerprint_never_contains_secret():
    f1 = core.finding("VG4-SECRET", "critical", "Possible credential AKIAABCDEFGHIJKLMNOP",
                      path="src/cfg.py", order=0)
    f2 = core.finding("VG4-SECRET", "critical", "Possible credential AKIAABCDEFGHIJKLMNOP",
                      path="src/cfg.py", order=1)
    assert f1.fingerprint.startswith("sha256:") and len(f1.fingerprint) == 71
    assert f1.fingerprint != f2.fingerprint
    assert "AKIA" not in f1.message and "AKIA" not in f1.fingerprint
    assert f1.cwe == ("CWE-798",)


def test_feedback_is_redacted_and_capped():
    msg = "token=supersecretvalue123 and " + "x" * 5000
    out = core.safe_feedback(msg)
    assert "supersecretvalue123" not in out
    assert len(out.encode("utf-8")) <= 4096


def test_receipt_chain_and_replay(tmp_path):
    receipts = tmp_path / "receipts"
    p1 = {"verdict": "verified", "exit_code": 0, "profile": "lite",
          "gates": [{"id": "proof", "status": "pass"}]}
    p2 = {"verdict": "blocked", "exit_code": 1, "profile": "lite",
          "gates": [{"id": "proof", "status": "fail"}]}
    r1 = core.append_receipt(receipts, p1)
    r2 = core.append_receipt(receipts, p2)
    assert r1["payload"]["previous_receipt_sha256"] is None
    assert r2["payload"]["previous_receipt_sha256"] is not None
    files = sorted(receipts.glob("*.json"))
    loaded = [json.loads(f.read_text(encoding="utf-8")) for f in files]
    assert core.verify_chain(loaded)
    assert core.replay_verdict(r2) == (1, "blocked")
    # An edit breaks the chain.
    loaded[0]["payload"]["verdict"] = "blocked"
    assert not core.verify_chain(loaded)


def test_schema_validation_accepts_reference_and_rejects_unknown(spec):
    core.validate_spec(spec)
    bad = dict(spec)
    bad["unknown_key"] = 1
    with pytest.raises(core.SchemaError):
        core.validate_spec(bad)


def test_receipt_schema_has_approval_fields(spec):
    from verigate import approval
    store = approval.Store()
    payload = {"verdict": "verified", "exit_code": 0, "profile": "lite",
               "assurance": "advisory", "gates": [],
               "approval": approval.approval_receipt_payload(store, spec)}
    core.validate_receipt({"schema": core.RECEIPT_VERSION, "payload": payload})
    assert set(payload["approval"]) >= {
        "ticket_cases", "answer_history", "second_review", "unresolved_reasons"}
