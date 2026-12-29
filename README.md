# VeriGate Prototype (Phase 1)

VeriGate is a verification pipeline for **RBAC authorization policies**. Given a declarative `spec.yaml`, it checks the spec for internal consistency, verifies an untrusted or AI-generated Dafny implementation (`Impl.dfy`) against the spec while blocking proof-cheating constructs, compiles it to Python, and exhaustively tests the generated package against an independent evaluator.

> **Status:** Phase 1 design proof (`rbac` domain, `python` target). It does not yet include a sandbox, watchdog, LLM integration, or signed verification receipts.

## How It Works

```text
spec.yaml ──▶ vg.sanity() ──▶ scan.py + dafny audit ──▶ dafny translate py (verified) ──▶ exhaustive Python check
```

1. **Spec Sanity (`VG2-*`)**: Checks `spec.yaml` for rule/invariant conflicts, vacuous invariants, dead allow rules, and example mismatches.
2. **Pre-Scan & Audit (`VG3-*`)**: Token-scans `Impl.dfy` to block `assume`, `expect`, `@Axiom`, unapproved `{:...}` attributes, heap/class features, `decreases *`, and module shadowing, then runs `dafny audit`.
3. **Formal Verification & Translation (`VG1-*`)**: Proves `Impl.Decide == Spec.Decision` and all spec invariants under deterministic resource limits, then translates Dafny to a typed Python package (`Role`, `Action`, frozen `Principal`/`Resource` dataclasses, `decide()`).
4. **Exhaustive Equivalence Check**: Tests every combination in the policy state space across `int`, `str`, and `UUID` IDs against the independent Python reference evaluator.

## Files

- `spec.yaml` — Sample document-access RBAC policy, invariants, and examples.
- `vg.py` — Spec loader, independent evaluator (`sanity`), Dafny code generator (`dafny`), and Python packager (`package`).
- `scan.py` — Token-level Dafny pre-scanner to reject proof-cheating and side-effect constructs.
- `judge.py` — End-to-end verification judge (`judge`) and exhaustive Python equivalence checker.
- `bench.py` — Replay suite covering 15 valid, buggy, adversarial proof-bypass, and broken-spec cases (plus an unproven-implementation check).
- `questions.py` — Mutation-based approval question selector that picks minimal test cases to expose plausible rule mistakes.

## Quick Start

Requires **Python 3.11+** and **Dafny 4.11.0**.

```bash
pip install -r requirements.txt
export DAFNY=/path/to/dafny/dafny

# Run the mutation-based question picker (does not require Dafny)
python3 questions.py

# Run the full verification replay suite (generates work/pkg/ on success)
python3 bench.py
```

## Feedback Welcome

If you are reviewing this Phase 1 prototype, feedback is especially welcome on:
- **Soundness / bypasses**: Any Dafny construct or proof trick that could slip past `scan.py` + `dafny audit` + `judge.py`.
- **Policy validation**: The mutation-based `questions.py` approach for surfacing rule mistakes to human reviewers.
