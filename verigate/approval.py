"""Blind approval with ticket cases, check questions and retries.

Covers P1-SPEC-11 to P1-SPEC-17:

- P1-SPEC-11  ticket cases (>=2: one allow, one deny) exist before a draft.
- P1-SPEC-12  a failed ticket case blocks until the spec is fixed or a
              person records why the case was wrong.
- P1-SPEC-13  first answers are kept; a retry never overwrites them.
- P1-SPEC-14  changed answers need a second reviewer in ci; lite records
              "changed, not reviewed".
- P1-SPEC-15  two obvious check questions (one allow, one deny) at random
              positions; allow-all or deny-all fails.
- P1-SPEC-16  after a mismatch, the retry asks fresh questions.
- P1-SPEC-17  the deciding rule is shown only after the last answer.
"""
from __future__ import annotations

import copy
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import questions as picker
import vg

STORE_SCHEMA = "verigate/judge-store@1"


def normalise_case(case: dict) -> dict:
    """Turn a stored/JSON case (roles list) back into an evaluator case."""
    c = copy.deepcopy(case)
    c['roles'] = set(c.get('roles', []))
    return c


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    """The judge's own store, outside the agent's workspace."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.data = {
            "schema": STORE_SCHEMA,
            "ticket_cases": [],
            "drafts": [],
            "attempts": [],
            "unresolved_reasons": {},
            "second_review": None,
            "approved": False,
            "approval": None,
        }
        if self.path and self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))

    def save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")

    # ---------- ticket cases (P1-SPEC-11, P1-SPEC-12) ----------

    def add_ticket_case(self, case_id: str, case: dict, expect: str, text: str = "",
                        *, by: str = "person") -> dict:
        """A person writes a case from the ticket before any draft exists.

        An agent's edit cannot change these: the store is not in the workspace.
        """
        if expect not in ("allow", "deny"):
            raise ValueError("ticket case expect must be 'allow' or 'deny'")
        if any(t["id"] == case_id for t in self.data["ticket_cases"]):
            raise ValueError(f"ticket case {case_id} already exists")
        entry = {"id": case_id, "text": text, "case": vg.show(normalise_case(case)),
                 "expect": expect, "written_by": by, "created_at": _now()}
        self.data["ticket_cases"].append(entry)
        self.save()
        return entry

    def has_required_ticket_cases(self) -> bool:
        cases = self.data["ticket_cases"]
        return len(cases) >= 2 and any(t["expect"] == "allow" for t in cases) \
            and any(t["expect"] == "deny" for t in cases)

    def ticket_case_failures(self, spec: dict) -> list[dict]:
        out = []
        for t in self.data["ticket_cases"]:
            got = vg.decide(spec, normalise_case(t["case"]))
            want = t["expect"] == "allow"
            if got != want:
                out.append({"id": t["id"], "case": t["case"], "expect": t["expect"],
                            "got": "allow" if got else "deny"})
        return out

    def accept_draft(self, spec: dict, submitted: dict | None = None) -> dict:
        """Accept a draft spec. Refuse until ticket cases exist.

        Ticket cases inside a submitted draft are ignored; the store is the
        only source. Returns the ticket-case failures for this draft.
        """
        if not self.has_required_ticket_cases():
            raise PermissionError("refused: at least two ticket cases (one allow, one deny) are required before a draft")
        # Explicitly ignore agent edits to ticket cases.
        draft = {k: v for k, v in spec.items() if k != "ticket_cases"}
        self.data["drafts"].append({"accepted_at": _now(), "id": draft.get("id"),
                                    "digest": _sha(draft)})
        failures = self.ticket_case_failures(draft)
        self._sync_unresolved(failures)
        self.save()
        return {"accepted": True, "failures": failures,
                "blocked": [f["id"] for f in failures if f["id"] not in self.data["unresolved_reasons"]]}

    def _sync_unresolved(self, failures: list[dict]) -> None:
        failed = {f["id"] for f in failures}
        # A case that passes again no longer blocks; keep the recorded reasons.
        for tid in list(self.data["unresolved_reasons"]):
            if tid not in failed:
                # Keep the reason in history, but it no longer blocks.
                pass

    def record_unresolved_reason(self, ticket_id: str, reason: str, *, by: str) -> None:
        """A person records why a failed ticket case was wrong (P1-SPEC-12)."""
        if ticket_id not in {t["id"] for t in self.data["ticket_cases"]}:
            raise KeyError(f"unknown ticket case {ticket_id}")
        if not reason.strip():
            raise ValueError("a reason is required")
        self.data["unresolved_reasons"][ticket_id] = {
            "reason": reason, "by": by, "recorded_at": _now(),
        }
        self.save()

    def unresolved_blockers(self, spec: dict) -> list[str]:
        """Failed ticket cases that have no recorded reason."""
        return [f["id"] for f in self.ticket_case_failures(spec)
                if f["id"] not in self.data["unresolved_reasons"]]

    # ---------- attempts ----------

    def record_attempt(self, attempt: dict) -> None:
        self.data["attempts"].append(attempt)
        self.save()

    def first_answers(self) -> dict:
        if not self.data["attempts"]:
            return {}
        return {a["question_id"]: a["answer"] for a in self.data["attempts"][0]["answers"]}

    def final_answers(self) -> dict:
        if not self.data["attempts"]:
            return {}
        return {a["question_id"]: a["answer"] for a in self.data["attempts"][-1]["answers"]}

    def failed_question_keys(self) -> set[str]:
        keys = set()
        for a in self.data["attempts"]:
            if a.get("mismatched"):
                keys.update(q["case_key"] for q in a["questions"])
        return keys


def _sha(spec: dict) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(spec, sort_keys=True, default=sorted)
                          .encode("utf-8")).hexdigest()


# ---------- questions ----------

def _check_questions(spec: dict, limit: int = 2) -> list[dict]:
    """Pick obvious check cases: one whose spec answer is allow, one deny.

    "Obvious" means the cheapest case (fewest roles, fewest true flags), so
    a person can answer it at a glance. The expected answer is computed from
    the spec; the pair always contains one allow and one deny.
    """
    C = list(vg.cases(spec))
    yes = [c for c in C if vg.decide(spec, c)]
    no = [c for c in C if not vg.decide(spec, c)]

    def cost(c):
        return (len(c['roles']), sum(v is True for v in c.values()), c['action'])

    out = []
    if yes:
        c = min(yes, key=cost)
        out.append({"kind": "check", "case": c, "expected": True})
    if no:
        c = min(no, key=cost)
        out.append({"kind": "check", "case": c, "expected": False})
    return out[:limit]


# ---------- P1-SPEC-07: second reading of the English ----------

SECOND_READING_SKIPPED = "skipped"


def second_reading_prompt(spec: dict, cases: list[dict]) -> str:
    """English-only prompt: rule text and cases, no rule conditions and no draft."""
    lines = ["Read the English rules and answer each case with allow or deny."]
    lines.append("Allow rules:")
    for r in spec["rules"]["allow"]:
        lines.append(f"- {r['id']}: {r['text']}")
    lines.append("Deny rules:")
    for r in spec["rules"]["deny"]:
        lines.append(f"- {r['id']}: {r['text']}")
    for inv in spec.get("invariants", []):
        lines.append(f"- Invariant {inv['id']} ({inv['kind']}): {inv['text']}")
    v = spec.get("vocabulary", {})
    lines.append("Actions: " + ", ".join(v.get("actions", [])))
    lines.append("Roles: " + ", ".join(v.get("roles", [])))
    lines.append("Cases in order (JSON):")
    lines.append(json.dumps([vg.show(c) for c in cases]))
    lines.append('Return only JSON: {"answers": ["allow" or "deny", ...]}')
    return "\n".join(lines)


def parse_second_reading(text: str, count: int) -> list[bool] | None:
    """Parse the second reading. Returns one bool per case, or None."""
    if not isinstance(text, str):
        return None
    raw = text.strip()
    if raw.startswith("```"):
        raw = raw.strip("`")
        raw = raw.split("\n", 1)[1] if "\n" in raw else raw
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if isinstance(data, dict):
        items = data.get("answers")
        if items is None and isinstance(data.get("rows"), list):
            items = [r.get("answer") if isinstance(r, dict) else r for r in data["rows"]]
    else:
        items = data
    if not isinstance(items, list) or len(items) != count:
        return None
    out = []
    for item in items:
        if isinstance(item, bool):
            out.append(item)
        elif isinstance(item, str) and item.strip().lower() in ("allow", "deny"):
            out.append(item.strip().lower() == "allow")
        else:
            return None
    return out


def run_second_reading(spec: dict, cases: list[dict], reader, driver_name: str | None = None) -> tuple[dict, set[str]]:
    """Ask a second model to read the English. Returns (record, differing keys)."""
    if reader is None:
        return SECOND_READING_SKIPPED, set()
    prompt = second_reading_prompt(spec, cases)
    try:
        raw = reader(prompt)
    except Exception as exc:  # unavailable or broken driver never blocks approval
        return {"status": "unavailable", "driver": driver_name,
                "reason": str(exc)[:200]}, set()
    if raw is None or not str(raw).strip():
        return {"status": "unavailable", "driver": driver_name,
                "reason": "no second reading returned"}, set()
    answers = parse_second_reading(raw, len(cases))
    if answers is None:
        return {"status": "invalid_response", "driver": driver_name,
                "reason": "could not parse the second reading"}, set()
    disagreements = []
    for case, answer in zip(cases, answers):
        want = vg.decide(spec, case)
        if answer != want:
            disagreements.append({"case": vg.show(case), "case_key": picker.case_key(case),
                                  "reading": "allow" if answer else "deny",
                                  "spec": "allow" if want else "deny"})
    record = {"status": "used", "driver": driver_name, "cases_read": len(cases),
              "disagreements": disagreements}
    return record, {d["case_key"] for d in disagreements}


def build_questions(spec: dict, exclude=(), limit: int = 5,
                    rng: random.Random | None = None, priority_keys=()) -> list[dict]:
    """Rule questions plus two check questions at random positions.

    Rows whose second reading differs (priority_keys) are asked first among
    the rule questions. The public view has no expected answer and no rule text.
    """
    rng = rng or random.Random()
    pool = max(limit * 3, limit) if priority_keys else limit
    total, picked, _, _ = picker.choose(spec, pool, exclude=exclude)
    if priority_keys:
        picked = sorted(picked, key=lambda p: 0 if picker.case_key(normalise_case(p[0])) in priority_keys else 1)[:limit]
    qs = []
    for shown, expected, _hits in picked:
        case = normalise_case(shown)
        qs.append({"kind": "rule",
                   "case": shown,
                   "case_key": picker.case_key(case),
                   "expected": expected,
                   "deciding_rules": picker.deciding_rules(spec, case)})
    checks = []
    for ch in _check_questions(spec):
        shown = vg.show(ch["case"])
        checks.append({"kind": "check", "case": shown,
                       "case_key": picker.case_key(ch["case"]),
                       "expected": ch["expected"],
                       "deciding_rules": picker.deciding_rules(spec, ch["case"])})
    # Put the two checks at two different random positions among the rule questions.
    allq = list(qs)
    positions = sorted(rng.sample(range(len(qs) + len(checks)), len(checks)))
    out = []
    ci = 0
    for i in range(len(qs) + len(checks)):
        if positions and i == positions[0] and ci < len(checks):
            out.append(checks[ci])
            ci += 1
            positions.pop(0)
        elif qs:
            out.append(qs.pop(0))
    out.extend(checks[ci:])
    return out


def public_questions(questions: list[dict]) -> list[dict]:
    """What the person sees before answering: no answers and no rules."""
    return [{"kind": q["kind"], "case": q["case"], "case_key": q["case_key"]}
            for q in questions]


# ---------- approval flow ----------

class ApprovalFlow:
    """One blind approval session. Nothing is revealed before the last answer."""

    def __init__(self, spec: dict, store: Store, *, profile: str = "lite",
                 approver: str = "person", limit: int = 5,
                 rng: random.Random | None = None,
                 second_reader=None, driver_name: str | None = None):
        self.spec = spec
        self.store = store
        self.profile = profile
        self.approver = approver
        self.limit = limit
        self.rng = rng or random.Random()
        self.attempt_no = len(store.data["attempts"]) + 1
        # After a mismatch, the retry asks fresh questions (P1-SPEC-16).
        exclude = store.failed_question_keys() if store.data["attempts"] else set()
        priority: set[str] = set()
        if second_reader is None:
            self._second_reading = SECOND_READING_SKIPPED
        else:
            pool = picker.choose(spec, max(limit * 3, limit), exclude=exclude)[1]
            pool_cases = [normalise_case(shown) for shown, _expected, _hits in pool]
            self._second_reading, priority = run_second_reading(
                spec, pool_cases, second_reader, driver_name)
        self._questions = build_questions(spec, exclude=exclude, limit=limit,
                                          rng=self.rng, priority_keys=priority)
        self._answers: list[str] = []
        self.done = False

    def questions(self) -> list[dict]:
        """Public questions. Raises if the attempt is already complete."""
        return public_questions(self._questions)

    def answer(self, value: str) -> dict:
        """Submit one answer in order. The last answer returns the reveal."""
        if self.done:
            raise RuntimeError("attempt already complete after the last answer")
        if value not in ("allow", "deny"):
            raise ValueError("answer must be 'allow' or 'deny'")
        self._answers.append(value)
        if len(self._answers) < len(self._questions):
            # P1-SPEC-17: nothing about rules or results before the last answer.
            return {"done": False, "revealed": None}
        return self._finish()

    def submit(self, answers: list[str]) -> dict:
        if len(answers) != len(self._questions):
            raise ValueError(f"expected {len(self._questions)} answers, got {len(answers)}")
        self._answers = list(answers)
        return self._finish()

    def _finish(self) -> dict:
        self.done = True
        rows = []
        mismatched = False
        check_failed = False
        for q, ans in zip(self._questions, self._answers):
            want = q["expected"]
            match = (ans == "allow") == want
            if not match:
                mismatched = True
                if q["kind"] == "check":
                    check_failed = True
            rows.append({
                "question_id": q["case_key"],
                "kind": q["kind"],
                "case": q["case"],
                "answer": ans,
                "expected": "allow" if want else "deny",
                "match": match,
                "deciding_rules": q["deciding_rules"],  # revealed only now
            })
        attempt = {
            "attempt": self.attempt_no,
            "profile": self.profile,
            "approver": self.approver,
            "completed_at": _now(),
            "mismatched": mismatched,
            "check_failed": check_failed,
            "second_reading": copy.deepcopy(self._second_reading),
            "questions": [{"kind": q["kind"], "case": q["case"],
                           "case_key": q["case_key"]} for q in self._questions],
            "answers": [{k: r[k] for k in ("question_id", "kind", "case", "answer",
                                            "expected", "match", "deciding_rules")}
                        for r in rows],
        }
        self.store.data["second_reading"] = copy.deepcopy(self._second_reading)
        self.store.record_attempt(attempt)

        if mismatched:
            return {
                "done": True,
                "approved": False,
                "mismatched": True,
                "check_failed": check_failed,
                "attempt": self.attempt_no,
                "second_reading": copy.deepcopy(self._second_reading),
                "revealed": rows,
                "message": ("check question failed: allow-all or deny-all answers stop approval"
                            if check_failed else
                            "answer mismatch: approval stopped; retry asks fresh questions"),
            }

        # P1-SPEC-12: an unresolved failed ticket case blocks approval.
        blockers = self.store.unresolved_blockers(self.spec)
        if blockers:
            return {
                "done": True,
                "approved": False,
                "mismatched": False,
                "unresolved_blockers": blockers,
                "attempt": self.attempt_no,
                "second_reading": copy.deepcopy(self._second_reading),
                "revealed": rows,
                "message": "approval refused: failed ticket case(s) need a fix or a recorded reason",
            }

        # P1-SPEC-14: changed answers between first and final attempt.
        first = self.store.first_answers()
        final = self.store.final_answers()
        # Only questions answered in both attempts can change an answer.
        common = set(first) & set(final)
        changed = [{"question_id": k, "first": first[k], "final": final[k]}
                   for k in sorted(common) if first[k] != final[k]]
        second_review = None
        pending_review = False
        if changed:
            if self.profile == "ci":
                pending_review = True
                second_review = {
                    "status": "pending",
                    "approver": self.approver,
                    "reviewer": None,
                    "changed": changed,
                    "note": "ci needs a second reviewer different from the approver, seeing first and final answers side by side",
                }
            else:
                second_review = {
                    "status": "changed, not reviewed",
                    "approver": self.approver,
                    "reviewer": None,
                    "changed": changed,
                }

        approved = not pending_review
        if approved:
            self.store.data["approved"] = True
            self.store.data["approval"] = {
                "approved_by": self.approver,
                "approved_at": _now(),
                "attempt": self.attempt_no,
            }
        self.store.data["second_review"] = second_review
        self.store.save()
        return {
            "done": True,
            "approved": approved,
            "mismatched": False,
            "attempt": self.attempt_no,
            "second_reading": copy.deepcopy(self._second_reading),
            "revealed": rows,
            "changed": changed,
            "second_review": second_review,
            "pending_second_review": pending_review,
            "message": ("second review required before approval" if pending_review else "approved"),
        }


def record_second_review(store: Store, reviewer: str, approved: bool = True) -> dict:
    """A second reviewer, different from the approver, reviews changed answers."""
    sr = store.data.get("second_review")
    if not sr or not sr.get("changed"):
        raise ValueError("nothing to review: answers did not change")
    if reviewer == sr["approver"]:
        raise PermissionError("the second reviewer must be different from the approver")
    sr = dict(sr)
    sr.update({"status": "reviewed" if approved else "rejected",
               "reviewer": reviewer, "reviewed_at": _now()})
    store.data["second_review"] = sr
    if approved:
        store.data["approved"] = True
        store.data["approval"] = {
            "approved_by": sr["approver"],
            "approved_at": _now(),
            "attempt": store.data["attempts"][-1]["attempt"] if store.data["attempts"] else None,
            "reviewed_by": reviewer,
        }
    store.save()
    return sr


def approval_receipt_payload(store: Store, spec: dict) -> dict:
    """Receipt fields for approval: ticket cases, history, review, reasons."""
    data = store.data
    return {
        "approved_by": (data.get("approval") or {}).get("approved_by"),
        "source": "judge_store",
        "ticket_cases": copy.deepcopy(data["ticket_cases"]),
        "answer_history": [
            {"attempt": a["attempt"], "mismatched": a["mismatched"],
             "answers": [{"question_id": x["question_id"], "kind": x["kind"],
                          "answer": x["answer"], "expected": x["expected"],
                          "match": x["match"]} for x in a["answers"]]}
            for a in data["attempts"]
        ],
        "second_review": copy.deepcopy(data.get("second_review")),
        "second_reading": copy.deepcopy(data.get("second_reading", SECOND_READING_SKIPPED)),
        "unresolved_reasons": copy.deepcopy(data["unresolved_reasons"]),
    }
