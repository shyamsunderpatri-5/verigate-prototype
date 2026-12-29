"""P1-SPEC-11 to P1-SPEC-18: approval, ticket cases, check questions, retries."""
import copy
import random
import pytest

import questions as picker
import vg
from verigate import approval


def load():
    return vg.load("spec.yaml")


def bad_spec_missing_owner():
    s = copy.deepcopy(load())
    for r in s["rules"]["allow"]:
        if r["id"] == "R2":
            del r["when"]["is_owner"]
    return vg.load(s)


def answer_all(spec, qs, wrong=()):
    """Answer every question correctly except indexes in *wrong*."""
    out = []
    for i, q in enumerate(qs):
        correct = vg.decide(spec, approval.normalise_case(q["case"]))
        val = "allow" if correct else "deny"
        if i in wrong:
            val = "deny" if val == "allow" else "allow"
        out.append(val)
    return out


def make_store_with_tickets(tmp_path):
    store = approval.Store(tmp_path / "judge-store.json")
    store.add_ticket_case("T1", {"action": "edit", "roles": ["editor"],
                                 "same_tenant": True, "is_owner": True,
                                 "suspended": False, "locked": False},
                          "allow", "An editor can edit a document they own.")
    store.add_ticket_case("T2", {"action": "edit", "roles": ["editor"],
                                 "same_tenant": True, "is_owner": False,
                                 "suspended": False, "locked": False},
                          "deny", "An editor cannot edit a document they do not own.")
    return store


# P1-SPEC-11 ---------------------------------------------------------------

def test_ticket_cases_required_before_draft(tmp_path):
    store = approval.Store(tmp_path / "store.json")
    with pytest.raises(PermissionError):
        store.accept_draft(load())
    store.add_ticket_case("T1", {"action": "read", "roles": ["viewer"],
                                 "same_tenant": True, "is_owner": False,
                                 "suspended": False, "locked": False}, "allow")
    with pytest.raises(PermissionError):  # only one, and no deny case yet
        store.accept_draft(load())


def test_ticket_cases_include_one_allow_and_one_deny(tmp_path):
    store = make_store_with_tickets(tmp_path)
    assert store.has_required_ticket_cases()
    res = store.accept_draft(load())
    assert res["accepted"] and res["failures"] == [] and res["blocked"] == []


def test_agent_edit_to_ticket_cases_changes_nothing(tmp_path):
    store = make_store_with_tickets(tmp_path)
    fake = copy.deepcopy(load())
    fake["ticket_cases"] = [{"id": "T1", "case": {}, "expect": "deny", "written_by": "agent"}]
    store.accept_draft(fake, submitted=fake)
    assert [t["id"] for t in store.data["ticket_cases"]] == ["T1", "T2"]
    assert store.data["ticket_cases"][0]["expect"] == "allow"


def test_missing_owner_condition_fails_ticket_case(tmp_path):
    store = make_store_with_tickets(tmp_path)
    res = store.accept_draft(bad_spec_missing_owner())
    assert "T2" in [f["id"] for f in res["failures"]]
    assert "T2" in res["blocked"]


# P1-SPEC-12 ---------------------------------------------------------------

def test_failed_ticket_case_blocks_approval_until_reason(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = bad_spec_missing_owner()
    store.accept_draft(spec)
    flow = approval.ApprovalFlow(spec, store, profile="lite", rng=random.Random(1))
    qs = flow.questions()
    res = flow.submit(answer_all(spec, qs))
    assert res["approved"] is False
    assert res["unresolved_blockers"] == ["T2"]

    store.record_unresolved_reason("T2", "The ticket wording was wrong for this tenant.", by="reviewer@example.com")
    flow2 = approval.ApprovalFlow(spec, store, profile="lite", rng=random.Random(2))
    res2 = flow2.submit(answer_all(spec, flow2.questions()))
    assert res2["approved"] is True
    payload = approval.approval_receipt_payload(store, spec)
    assert payload["unresolved_reasons"]["T2"]["reason"] == "The ticket wording was wrong for this tenant."
    assert "T2" in payload["unresolved_reasons"]


# P1-SPEC-13 ---------------------------------------------------------------

def test_three_attempts_are_kept_in_order_and_first_answers_kept(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    for seed, wrong in ((1, (0,)), (2, (1,)), (3, ())):
        flow = approval.ApprovalFlow(spec, store, rng=random.Random(seed))
        flow.submit(answer_all(spec, flow.questions(), wrong=wrong))
    assert [a["attempt"] for a in store.data["attempts"]] == [1, 2, 3]
    first_snapshot = copy.deepcopy(store.data["attempts"][0]["answers"])
    assert store.first_answers() == {a["question_id"]: a["answer"] for a in first_snapshot}
    # All three sets exist and are not overwritten.
    assert len(store.data["attempts"]) == 3
    assert store.data["attempts"][0]["mismatched"] is True
    assert store.data["attempts"][1]["mismatched"] is True
    assert store.data["attempts"][2]["mismatched"] is False


# P1-SPEC-14 ---------------------------------------------------------------

def test_lite_records_changed_not_reviewed(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    # First attempt: deny-all, fails the obvious allow check question.
    f1 = approval.ApprovalFlow(spec, store, profile="lite", approver="asha", rng=random.Random(1))
    r1 = f1.submit(["deny"] * len(f1.questions()))
    assert r1["mismatched"] and r1["check_failed"]
    # Second attempt: all correct. The repeated check question changes answer.
    f2 = approval.ApprovalFlow(spec, store, profile="lite", approver="asha", rng=random.Random(2))
    r2 = f2.submit(answer_all(spec, f2.questions()))
    assert r2["approved"] is True
    assert r2["changed"], "changed answers must be recorded"
    assert r2["second_review"]["status"] == "changed, not reviewed"
    assert r2["second_review"]["reviewer"] is None


def test_ci_requires_second_reviewer_other_than_approver(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    f1 = approval.ApprovalFlow(spec, store, profile="ci", approver="asha", rng=random.Random(1))
    f1.submit(["deny"] * len(f1.questions()))
    f2 = approval.ApprovalFlow(spec, store, profile="ci", approver="asha", rng=random.Random(2))
    r2 = f2.submit(answer_all(spec, f2.questions()))
    assert r2["approved"] is False
    assert r2["pending_second_review"] is True
    assert r2["second_review"]["status"] == "pending"
    # Same person cannot review their own change.
    with pytest.raises(PermissionError):
        approval.record_second_review(store, "asha", approved=True)
    sr = approval.record_second_review(store, "ravi", approved=True)
    assert sr["reviewer"] == "ravi" and sr["status"] == "reviewed"
    assert store.data["approved"] is True
    # First vs final answers are shown side by side to the reviewer.
    assert all("first" in c and "final" in c for c in sr["changed"])
    assert any(c["first"] != c["final"] for c in sr["changed"])


# P1-SPEC-15 ---------------------------------------------------------------

def test_two_check_questions_one_allow_one_deny(tmp_path):
    spec = load()
    qs = approval.build_questions(spec, limit=5, rng=random.Random(4))
    checks = [q for q in qs if q["kind"] == "check"]
    assert len(checks) == 2
    assert {q["expected"] for q in checks} == {True, False}
    # Random positions: across seeds the checks move.
    layouts = set()
    for seed in range(25):
        q = approval.build_questions(spec, limit=5, rng=random.Random(seed))
        layouts.add(tuple(i for i, x in enumerate(q) if x["kind"] == "check"))
    assert len(layouts) > 1


def test_allow_all_answers_fail_approval(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    flow = approval.ApprovalFlow(spec, store, rng=random.Random(3))
    res = flow.submit(["allow"] * len(flow.questions()))
    assert res["approved"] is False and res["mismatched"] is True
    assert res["check_failed"] is True


def test_deny_all_answers_fail_approval(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    flow = approval.ApprovalFlow(spec, store, rng=random.Random(3))
    res = flow.submit(["deny"] * len(flow.questions()))
    assert res["approved"] is False and res["mismatched"] is True
    assert res["check_failed"] is True


# P1-SPEC-16 ---------------------------------------------------------------

def test_retry_asks_fresh_questions(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    f1 = approval.ApprovalFlow(spec, store, rng=random.Random(5))
    q1 = f1.questions()
    f1.submit(answer_all(spec, q1, wrong=(0,)))
    assert store.data["attempts"][-1]["mismatched"] is True
    f2 = approval.ApprovalFlow(spec, store, rng=random.Random(6))
    q2 = f2.questions()
    rule1 = {q["case_key"] for q in q1 if q["kind"] == "rule"}
    rule2 = {q["case_key"] for q in q2 if q["kind"] == "rule"}
    assert rule1 and rule2
    assert rule1.isdisjoint(rule2), "failed attempt questions must not repeat while fresh ones remain"


# P1-SPEC-17 ---------------------------------------------------------------

def test_reveal_only_after_last_answer(tmp_path):
    store = make_store_with_tickets(tmp_path)
    spec = load()
    store.accept_draft(spec)
    flow = approval.ApprovalFlow(spec, store, rng=random.Random(7))
    public = flow.questions()
    # Nothing about rules or results is visible before the last answer.
    for q in public:
        assert set(q) == {"kind", "case", "case_key"}
        assert "expected" not in q and "deciding_rules" not in q

    answers = answer_all(spec, public)
    for a in answers[:-1]:
        r = flow.answer(a)
        assert r["done"] is False and r["revealed"] is None
    final = flow.answer(answers[-1])
    assert final["done"] is True
    revealed = final["revealed"]
    assert len(revealed) == len(public)
    for row in revealed:
        assert row["deciding_rules"], "each case shows the exact rule that decided it"
        assert all({"id", "side", "text"} <= set(r) for r in row["deciding_rules"])
    rule_ids = {r["id"] for row in revealed for r in row["deciding_rules"]}
    assert {"R1", "R2", "R3", "D1", "D2"} & rule_ids


# P1-SPEC-18 ---------------------------------------------------------------

def test_missing_condition_mutation_exposed_in_first_five_questions():
    spec = bad_spec_missing_owner()
    total, picked, left, live = picker.choose(spec, 5)
    names = [n for _, _, hits in picked for n in hits]
    assert "R2 plus is_owner" in live
    assert "R2 plus is_owner" in names
    # The exposing question is an editor editing a document they do not own.
    exposing = [shown for shown, _, hits in picked if "R2 plus is_owner" in hits][0]
    assert exposing["action"] == "edit" and "editor" in exposing["roles"]
    assert exposing["is_owner"] is False and exposing["same_tenant"] is True


def test_reference_ten_questions_expose_at_least_85_percent():
    spec = load()
    total, picked, left, live = picker.choose(spec, 10)
    exposed = total - len(left)
    assert exposed / total >= 0.85
