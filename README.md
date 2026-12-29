# VeriGate Prototype (Phase 1 + Phase 2/3 extensions)

VeriGate is a verification pipeline for **RBAC authorization policies**. Given a declarative `spec.yaml`, it checks the spec for internal consistency, verifies an untrusted or AI-generated Dafny implementation (`Impl.dfy`) against the spec while blocking proof-cheating constructs, compiles it to Python, and exhaustively tests the generated package against an independent evaluator.

This branch (`feat/p1-approval-updates-and-phase2-3`) adds the Dec 29, 2026 Phase 1 approval updates (P1-SPEC-11 to P1-SPEC-18) and the Phase 2 and Phase 3 features from the PRD. The original flat prototype files stay in place.

> **Status:** the judge is pure Python and needs no model. External runtimes (Dafny, container runtime, Postgres/MySQL, Opengrep, OSV-Scanner, Squawk, Schemathesis, Nuclei) are used when present; when a tool is missing the result is INCONCLUSIVE (exit 3), never a pass.

## How It Works (Phase 1)

```text
spec.yaml ──▶ vg.sanity() ──▶ scan.py + dafny audit ──▶ dafny translate py (verified) ──▶ exhaustive Python check
```

1. **Spec Sanity (`VG2-*`)**: Checks `spec.yaml` for rule/invariant conflicts, vacuous invariants, dead allow rules, and example mismatches.
2. **Pre-Scan & Audit (`VG3-*`)**: Token-scans `Impl.dfy` to block `assume`, `expect`, `@Axiom`, unapproved `{:...}` attributes, heap/class features, `decreases *`, and module shadowing, then runs `dafny audit`.
3. **Formal Verification & Translation (`VG1-*`)**: Proves `Impl.Decide == Spec.Decision` and all spec invariants under deterministic resource limits, then translates Dafny to a typed Python package (`Role`, `Action`, frozen `Principal`/`Resource` dataclasses, `decide()`).
4. **Exhaustive Equivalence Check**: Tests every combination in the policy state space across `int`, `str`, and `UUID` IDs against the independent Python reference evaluator.

## Files

### Original Phase 1 prototype
- `spec.yaml` — Sample document-access RBAC policy, invariants, examples, and **ticket cases** (P1-SPEC-11).
- `vg.py` — Spec loader, independent evaluator (`sanity`), Dafny code generator (`dafny`), and Python packager (`package`).
- `scan.py` — Token-level Dafny pre-scanner to reject proof-cheating and side-effect constructs.
- `judge.py` — End-to-end verification judge (`judge`) and exhaustive Python equivalence checker.
- `bench.py` — Original Phase 1 replay suite (needs Dafny).
- `questions.py` — Mutation-based approval question selector. Now also tries **missing conditions** (`is_owner: true`, etc.) and supports fresh retries (P1-SPEC-16/18).

### New package `verigate/`
- `verigate/core.py` — Frozen `GATE_API = "1.0"`, exit-code precedence (dispute 2 > fail 1 > inconclusive 3 > pass 0), normalized findings with safe fingerprints, redaction, canonical JSON, hash-chained receipts and replay, schema validation.
- `verigate/approval.py` — P1-SPEC-11 to P1-SPEC-17: ticket-case store before drafting, unresolved-case blocking, kept first answers, second reviewer for changed answers in `ci`, two check questions at random positions, fresh retry questions, deciding-rule reveal only after the last answer.
- `verigate/pricing.py` — P2-DOM-01/02/03: pricing domain in integer minor units and basis points, required `rounding_mode` and `discount_order`, independent Decimal reference (100,000 inputs), uniqueness proof that fails when a rule is removed.
- `verigate/host.py` — Host-code rules (VG3-TAMPER, VG3-SKIP, VG3-MOCK, VG3-BYPASS, report-only heuristics), redacting secret scan, hygiene rules, attestations, capped test runs (`spike` / `hang`, never leak claims).
- `verigate/static.py` — Bloat/spec surface diff and dead-code allowlist, supply-chain checks (missing package, risk signals, hash/wheel installs, OSV wrapper), database static checks (migrations, RLS direction, query rules, response models, list-route tenant filter), content-hash + tool-version cache, suppressions, parallel gate runner.
- `verigate/mcp.py` — stdio MCP server with exactly `verigate_check`, `verigate_status`, `verigate_explain`, `verigate_request_dispute`; workspace text is returned as untrusted data.
- `verigate/drivers.py` — handoff path guard, `acp` driver (refuses every file/terminal/permission request, empty scratch folder), cloud API driver (Bedrock / Vertex / Foundry identity checks), template fallback with a recorded reason.
- `verigate/properties.py` — property tests derived from invariants and rules; catches a host that swaps owner and user IDs.
- `verigate/isolation.py` — rootless read-only no-network judge container flags, app container, escape guards, network stage pinning, air-gap checks, app hooks, ephemeral migrations, RLS role/row checks, MySQL note.
- `verigate/ci.py` — protected base-branch inputs, code-owner review different from author, `ci` ignores draft and never calls a model.
- `verigate/dast.py` — loopback/created-container target guard, redirect checks, identity probes compared with the decision table (`VG8-BOLA`), list leak (`VG8-LEAK`), OpenAPI drift (`VG8-SCHEMA`), optional Schemathesis/Nuclei guards.
- `verigate/mutation.py` — host mutation score and spec-rule mutant scoring for integration tests.
- `verigate/standards.py` — SARIF 2.1.0, CWE / OWASP Top 10 2025 / OWASP API 2023 mapping, CycloneDX 1.5 SBOM, signed CI receipts bound to repo and commit.
- `verigate/ts_target.py` — TypeScript RBAC target (no Dafny type in the public API) with a runnable `node:test` suite; fast-check, Knip and Stryker are optional and reported when missing.
- `verigate/replay.py` — 25-case replay benchmark with exact exit code and rule ID; missing external runtimes are marked `pending`, never pass.

### Schemas and tests
- `schemas/` — JSON Schema for spec, policy, receipt and finding (including `ticket_cases`, `answer_history`, `second_review`, `unresolved_reasons`).
- `tests/` — pytest suite covering every requirement; `python -m pytest tests -q`.

## Quick Start

Requires **Python 3.11+**. Dafny 4.11.0 is needed only for proof cases.

```bash
pip install -r requirements.txt
export DAFNY=/path/to/dafny/dafny

# Approval question picker (no Dafny needed)
python questions.py

# Original Phase 1 replay suite (needs Dafny)
python bench.py

# Extended replay benchmark (pure-Python cases run; missing runtimes are pending)
python -m verigate.replay

# Unit and approval suites
python -m pytest tests -q

# MCP server over stdio
python -m verigate.mcp
```

## Verification Status

- Unit, approval, cheat, tamper and boundary suites: see the pytest result on this branch.
- Replay benchmark: pure-Python cases match on exit code and rule ID. Proof cases (`V01–V03`, `F01`, `D04`, `D06`) are marked `pending` where Dafny 4.11.0 is not installed (here: Windows, no Dafny).
- Container isolation, live Postgres/MySQL, Schemathesis and Nuclei need runtimes that are not present here; their checks return INCONCLUSIVE (exit 3) instead of a pass.

## Feedback Welcome

If you are reviewing this phase, feedback is especially welcome on:
- **Soundness / bypasses**: Any Dafny construct or proof trick that could slip past `scan.py` + `dafny audit` + `judge.py`.
- **Policy validation**: The mutation-based `questions.py` approach for surfacing rule mistakes to human reviewers, including missing conditions.
