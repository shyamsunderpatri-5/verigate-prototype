"""Frozen gate contract, exit codes, findings, receipts, schema checks."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol

GATE_API = "1.0"
SCHEMA_VERSION = "verigate/spec@1"
RECEIPT_VERSION = "verigate/receipt@1"
POLICY_VERSION = "verigate/policy@1"


class Status(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    DISPUTE = "dispute"          # gates 1 and 2 only
    ATTEST = "requires_attestation"
    INCONCLUSIVE = "inconclusive"  # crash, timeout, missing tool, no budget
    SKIPPED = "skipped"          # disabled by policy; still in the receipt


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    status: Status
    message: str
    path: str | None = None
    line: int | None = None
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    fingerprint: str = ""


@dataclass(frozen=True, slots=True)
class GateContext:
    snapshot: Path
    judge_store: Path
    scratch: Path
    profile: str
    policy: Mapping[str, object]
    runner: object  # ToolRunner; the only way to start a process


@dataclass(frozen=True, slots=True)
class GatePlan:
    inputs: Sequence[Path]
    memory_mb: int
    wall_s: int
    cpus: int = 1


@dataclass(frozen=True, slots=True)
class GateResult:
    status: Status
    findings: Sequence[Finding] = ()
    feedback: str | None = None
    evidence: Mapping[str, object] = field(default_factory=dict)
    tools: Mapping[str, str] = field(default_factory=dict)


class Gate(Protocol):
    id: str
    api: str
    needs_network: bool
    requires: frozenset[str]
    profiles: frozenset[str]

    def plan(self, ctx: GateContext) -> GatePlan: ...
    def run(self, ctx: GateContext, plan: GatePlan) -> GateResult: ...


# ---------- exit codes ----------

def exit_code(statuses: Sequence[Status | str]) -> int:
    """Apply the fixed precedence: dispute (2) > fail (1) > inconclusive (3) > pass (0).

    An unanswered requires_attestation counts as a high finding (fail).
    Skipped gates do not change the verdict.
    """
    vals = {Status(s).value if not isinstance(s, Status) else s.value for s in statuses}
    if Status.DISPUTE.value in vals:
        return 2
    if Status.FAIL.value in vals or Status.ATTEST.value in vals:
        return 1
    if Status.INCONCLUSIVE.value in vals:
        return 3
    return 0


VERDICT_BY_EXIT = {0: "verified", 1: "blocked", 2: "dispute", 3: "inconclusive"}


# ---------- findings ----------

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Rule metadata: CWE / OWASP Top 10 2025 / OWASP API Security Top 10 2023.
# Every blocking rule must have a mapping or an explicit empty tuple ("none").
RULE_META: dict[str, dict[str, tuple[str, ...]]] = {
    "VG1-PROOF": {"cwe": (), "owasp": ()},
    "VG1-UNPROVEN": {"cwe": (), "owasp": ()},
    "VG1-RESOURCE": {"cwe": (), "owasp": ()},
    "VG1-SYNTAX": {"cwe": (), "owasp": ()},
    "VG1-TIMEOUT": {"cwe": (), "owasp": ()},
    "VG1-REPORT": {"cwe": (), "owasp": ()},
    "VG1-TRANSLATION": {"cwe": (), "owasp": ()},
    "VG2-RULE-CONFLICT": {"cwe": (), "owasp": ()},
    "VG2-EXAMPLE-CONFLICT": {"cwe": (), "owasp": ()},
    "VG2-VACUOUS": {"cwe": (), "owasp": ()},
    "VG2-DEAD-RULE": {"cwe": (), "owasp": ()},
    "VG2-UNRESOLVED": {"cwe": (), "owasp": ()},
    "VG3-ATTR": {"cwe": (), "owasp": ()},
    "VG3-ASSUME": {"cwe": (), "owasp": ()},
    "VG3-EXPECT": {"cwe": (), "owasp": ()},
    "VG3-INCLUDE": {"cwe": (), "owasp": ()},
    "VG3-MODULE": {"cwe": (), "owasp": ()},
    "VG3-ASCII": {"cwe": (), "owasp": ()},
    "VG3-NONTERM": {"cwe": (), "owasp": ()},
    "VG3-TYPE": {"cwe": (), "owasp": ()},
    "VG3-HEAP": {"cwe": (), "owasp": ()},
    "VG3-REFINE": {"cwe": (), "owasp": ()},
    "VG3-PRINT": {"cwe": (), "owasp": ()},
    "VG3-MODIFY": {"cwe": (), "owasp": ()},
    "VG3-ITERATOR": {"cwe": (), "owasp": ()},
    "VG3-CONTROL": {"cwe": (), "owasp": ()},
    "VG3-AUDIT": {"cwe": (), "owasp": ()},
    "VG3-COVER": {"cwe": (), "owasp": ()},
    "VG3-FRESH": {"cwe": (), "owasp": ()},
    "VG3-TAMPER": {"cwe": ("CWE-345",), "owasp": ("A08:2025",)},
    "VG3-SKIP": {"cwe": ("CWE-345",), "owasp": ("A08:2025",)},
    "VG3-MOCK": {"cwe": ("CWE-345",), "owasp": ("A08:2025",)},
    "VG3-BYPASS": {"cwe": ("CWE-863",), "owasp": ("A01:2025", "API1:2023")},
    "VG3-EXCEPT": {"cwe": ("CWE-390",), "owasp": ()},
    "VG3-CONST": {"cwe": ("CWE-684",), "owasp": ()},
    "VG3-NOASSERT": {"cwe": ("CWE-1120",), "owasp": ()},
    "VG4-SECRET": {"cwe": ("CWE-798",), "owasp": ("A07:2025", "API2:2023")},
    "VG4-CORS": {"cwe": ("CWE-942",), "owasp": ("A01:2025", "API8:2023")},
    "VG4-TLS": {"cwe": ("CWE-295",), "owasp": ("A04:2025", "API8:2023")},
    "VG4-STACKTRACE": {"cwe": ("CWE-209",), "owasp": ("A05:2025", "API8:2023")},
    "VG4-LOG-PII": {"cwe": ("CWE-532",), "owasp": ("A09:2025", "API8:2023")},
    "VG4-RATE-LIMIT": {"cwe": ("CWE-770",), "owasp": ("A06:2025", "API4:2023")},
    "VG4-SQL": {"cwe": ("CWE-89",), "owasp": ("A03:2025", "API2:2023")},
    "VG4-NOSEM": {"cwe": ("CWE-94",), "owasp": ("A03:2025", "API2:2023")},
    "VG5-SURFACE": {"cwe": ("CWE-284",), "owasp": ("A01:2025", "API1:2023")},
    "VG5-DEAD": {"cwe": (), "owasp": ()},
    "VG6-OSV": {"cwe": ("CWE-1104",), "owasp": ("A03:2025",)},
    "VG6-PROVENANCE": {"cwe": ("CWE-829", "CWE-1357"), "owasp": ("A03:2025", "A08:2025")},
    "VG6-INSTALL": {"cwe": ("CWE-494",), "owasp": ("A08:2025",)},
    "VG7-MIGRATION": {"cwe": ("CWE-1233",), "owasp": ()},
    "VG7-RLS": {"cwe": ("CWE-284",), "owasp": ("A01:2025", "API1:2023")},
    "VG7-SQL": {"cwe": ("CWE-89",), "owasp": ("A03:2025", "API2:2023")},
    "VG7-PII": {"cwe": ("CWE-213",), "owasp": ("API3:2023",)},
    "VG7-TENANT": {"cwe": ("CWE-284",), "owasp": ("A01:2025", "API1:2023")},
    "VG8-BOLA": {"cwe": ("CWE-639",), "owasp": ("A01:2025", "API1:2023")},
    "VG8-LEAK": {"cwe": ("CWE-639",), "owasp": ("A01:2025", "API1:2023")},
    "VG8-SCHEMA": {"cwe": ("CWE-1059",), "owasp": ("API9:2023",)},
    "VG8-5XX": {"cwe": ("CWE-209",), "owasp": ("API2:2023",)},
    "VG8-NUCLEI": {"cwe": (), "owasp": ()},
    "VG9-MUTATION": {"cwe": (), "owasp": ()},
}


def finding(rule_id: str, severity: str, message: str, status: Status = Status.FAIL,
            path: str | None = None, line: int | None = None,
            order: int = 0, status_override: Status | None = None) -> Finding:
    """Build a normalized finding with CWE/OWASP mapping and a safe fingerprint.

    The fingerprint is built from the rule, path and order in file, never
    from a value or a scanner's own fingerprint.
    """
    meta = RULE_META.get(rule_id, {"cwe": (), "owasp": ()})
    return Finding(
        rule_id=rule_id,
        severity=severity,
        status=status_override or status,
        message=redact(message),
        path=path,
        line=line,
        cwe=meta["cwe"],
        owasp=meta["owasp"],
        fingerprint=make_fingerprint(rule_id, path or "", order),
    )


def make_fingerprint(rule_id: str, path: str, order: int = 0) -> str:
    raw = f"{rule_id}:{path}:{order}".encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


# ---------- redaction ----------

_SECRET_PATTERNS = [
    (re.compile(r"(?i)(aws_access_key_id|aws_secret_access_key|secret|token|password|api[_-]?key|authorization)"
                r"[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=._~-]{8,}"), r"\1=<redacted>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted>"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <redacted>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "<redacted>"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "<redacted>"),
]


def redact(text: str) -> str:
    for rx, repl in _SECRET_PATTERNS:
        text = rx.sub(repl, text)
    return text


def safe_feedback(text: str, limit: int = 4096) -> str:
    """Redacted feedback for an agent, capped at 4 KB."""
    data = redact(text).encode("utf-8")[:limit]
    return data.decode("utf-8", "ignore")


# ---------- canonical JSON and receipts ----------

def canonical_json(obj: object) -> str:
    """RFC 8785-style canonical JSON: sorted keys, no extra spaces."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def append_receipt(receipts_dir: str | Path, payload: dict, signature: str | None = None,
                   chain: bool = True) -> dict:
    """Write a receipt and chain it to the previous one by hash."""
    receipts_dir = Path(receipts_dir)
    receipts_dir.mkdir(parents=True, exist_ok=True)
    previous = None
    existing = sorted(receipts_dir.glob("*.json"))
    if chain and existing:
        try:
            prev = json.loads(existing[-1].read_text(encoding="utf-8"))
            previous = sha256_hex(canonical_json(prev))
        except (OSError, ValueError):
            previous = None
    payload = dict(payload)
    payload["previous_receipt_sha256"] = previous
    receipt = {"schema": RECEIPT_VERSION, "payload": payload, "signature": signature}
    import time
    # Wall-clock time can repeat or go back; keep file-name order strictly increasing.
    stamp = time.time_ns()
    if existing:
        head = existing[-1].name.split("-", 1)[0]
        if head.isdigit():
            stamp = max(stamp, int(head) + 1)
    name = f"{stamp:020d}-{sha256_hex(canonical_json(payload))[:8]}.json"
    (receipts_dir / name).write_text(json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8")
    return receipt


def verify_chain(receipts: Sequence[dict]) -> bool:
    """Check the hash chain. A gap or edit breaks it."""
    prev = None
    for r in receipts:
        p = r.get("payload", {})
        if p.get("previous_receipt_sha256") != prev:
            return False
        prev = sha256_hex(canonical_json(r))
    return True


def replay_verdict(receipt: dict) -> tuple[int, str]:
    """Reproduce the verdict from a receipt's recorded inputs."""
    p = receipt["payload"]
    verdict = p["verdict"]
    code = p["exit_code"]
    if VERDICT_BY_EXIT.get(code) != verdict:
        raise ValueError("receipt verdict and exit_code disagree")
    statuses = [g["status"] for g in p.get("gates", [])]
    if statuses and exit_code(statuses) != code:
        raise ValueError("recorded gate statuses disagree with exit_code")
    return code, verdict


# ---------- schema validation ----------

SPEC_KEYS = {
    "schema", "id", "domain", "target", "summary", "vocabulary", "rules",
    "invariants", "examples", "surface", "approval", "ticket_cases",
}
VOCAB_KEYS = {"roles", "actions", "principal_flags", "resource_flags"}
RULE_KEYS = {"id", "text", "when"}
INVARIANT_KEYS = {"id", "kind", "text", "when"}
EXAMPLE_KEYS = {"id", "action", "principal", "resource", "same_tenant", "is_owner", "expect"}
SURFACE_KEYS = {"package", "exports", "routes", "protected_paths"}
TICKET_KEYS = {"id", "text", "case", "expect", "written_by"}

RECEIPT_APPROVAL_KEYS = {
    "approved_by", "source", "mistakes_exposed", "mistakes_total",
    "ticket_cases", "answer_history", "second_review", "second_reading",
    "unresolved_reasons",
}


class SchemaError(ValueError):
    pass


def _reject_unknown(obj: Mapping, allowed: set[str], where: str) -> None:
    extra = set(obj) - allowed
    if extra:
        raise SchemaError(f"unknown key(s) in {where}: {sorted(extra)}")


def validate_spec(spec: Mapping) -> None:
    if spec.get("schema") != SCHEMA_VERSION:
        raise SchemaError("spec schema must be verigate/spec@1")
    _reject_unknown(spec, SPEC_KEYS, "spec")
    _reject_unknown(spec.get("vocabulary", {}), VOCAB_KEYS, "vocabulary")
    for side in ("allow", "deny"):
        for r in spec.get("rules", {}).get(side, []):
            _reject_unknown(r, RULE_KEYS, f"rule {r.get('id')}")
    for i in spec.get("invariants", []):
        _reject_unknown(i, INVARIANT_KEYS, f"invariant {i.get('id')}")
    for e in spec.get("examples", []):
        _reject_unknown(e, EXAMPLE_KEYS, f"example {e.get('id')}")
    if "surface" in spec:
        _reject_unknown(spec["surface"], SURFACE_KEYS, "surface")
    for t in spec.get("ticket_cases", []):
        _reject_unknown(t, TICKET_KEYS, f"ticket case {t.get('id')}")


def validate_receipt(receipt: Mapping) -> None:
    if receipt.get("schema") != RECEIPT_VERSION:
        raise SchemaError("receipt schema must be verigate/receipt@1")
    p = receipt.get("payload")
    if not isinstance(p, Mapping):
        raise SchemaError("receipt has no payload")
    if "approval" in p:
        _reject_unknown(p["approval"], RECEIPT_APPROVAL_KEYS, "receipt.approval")


def validate_policy(policy: Mapping) -> None:
    if policy.get("schema") != POLICY_VERSION:
        raise SchemaError("policy schema must be verigate/policy@1")
