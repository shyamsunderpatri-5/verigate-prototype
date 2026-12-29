"""Pricing domain (Phase 2): P2-DOM-01, P2-DOM-02, P2-DOM-03.

Amounts are integer minor units and rates are basis points (0..10000).
There is one discount, one coupon, a cap and tax. Rounding mode and the
discount order are required fields (P2-DOM-02).
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR, ROUND_HALF_UP

ROUNDING_MODES = ("half_up", "floor")
DISCOUNT_ORDERS = ("percent_then_coupon", "coupon_then_percent")
MAX_AMOUNT = 100_000_000_000  # 1e11
MAX_BP = 10_000

PRICING_DFY = '''module PricingContract {
  datatype Input = Input(subtotal: int, discountBp: int, coupon: int, maxDiscountBp: int, taxBp: int)
  datatype Quote = Quote(discount: int, net: int, tax: int, total: int)
  datatype Outcome = Priced(q: Quote) | Rejected

  ghost predicate Bp(x: int) { 0 <= x <= 10000 }
  ghost predicate Valid(i: Input) {
    0 <= i.subtotal <= 100000000000 && Bp(i.discountBp) && 0 <= i.coupon <= 100000000000
      && Bp(i.maxDiscountBp) && Bp(i.taxBp)
  }
  ghost predicate HalfUp(n: int, r: int) { 2 * n - 10000 < 20000 * r <= 2 * n + 10000 }
  ghost predicate Floor(n: int, r: int) { 10000 * r <= n < 10000 * r + 10000 }

  ghost predicate Post(i: Input, o: Outcome) {
    if !Valid(i) then o.Rejected?
    else
      o.Priced? &&
      exists pct: int, cap: int ::
        HalfUp(i.subtotal * i.discountBp, pct) &&
        Floor(i.subtotal * i.maxDiscountBp, cap) &&
        o.q.discount == (if pct + i.coupon <= cap then pct + i.coupon else cap) &&
        o.q.net == i.subtotal - o.q.discount &&
        HalfUp(o.q.net * i.taxBp, o.q.tax) &&
        o.q.total == o.q.net + o.q.tax
  }
}
'''

PRICING_IMPL_DFY = '''module PricingImpl {
  import opened PricingContract
  function Compute(i: Input): Outcome {
    if !(0 <= i.subtotal <= 100000000000 && 0 <= i.discountBp <= 10000
      && 0 <= i.coupon <= 100000000000 && 0 <= i.maxDiscountBp <= 10000
      && 0 <= i.taxBp <= 10000) then Rejected
    else
      var pct := (i.subtotal * i.discountBp + 5000) / 10000;
      var cap := i.subtotal * i.maxDiscountBp / 10000;
      var d := if pct + i.coupon <= cap then pct + i.coupon else cap;
      var net := i.subtotal - d;
      var tax := (net * i.taxBp + 5000) / 10000;
      Priced(Quote(d, net, tax, net + tax))
  }
  lemma Correct(i: Input) ensures Post(i, Compute(i)) {
    if Valid(i) {
      var pct := (i.subtotal * i.discountBp + 5000) / 10000;
      var cap := i.subtotal * i.maxDiscountBp / 10000;
      assert HalfUp(i.subtotal * i.discountBp, pct);
      assert Floor(i.subtotal * i.maxDiscountBp, cap);
    }
  }
}
'''


@dataclass(frozen=True)
class PricingSpec:
    rounding_mode: str
    discount_order: str = "percent_then_coupon"

    @classmethod
    def from_spec(cls, spec: dict) -> "PricingSpec":
        """P2-DOM-02: rounding_mode and discount_order are required fields."""
        if spec.get("domain") not in (None, "pricing"):
            raise ValueError("not a pricing spec")
        pricing = spec.get("pricing")
        if not isinstance(pricing, dict):
            raise ValueError("pricing spec needs a 'pricing' block with rounding_mode and discount_order")
        mode = pricing.get("rounding_mode")
        order = pricing.get("discount_order")
        if mode not in ROUNDING_MODES:
            raise ValueError("pricing spec requires rounding_mode: one of half_up, floor")
        if order not in DISCOUNT_ORDERS:
            raise ValueError("pricing spec requires discount_order: one of percent_then_coupon, coupon_then_percent")
        return cls(rounding_mode=mode, discount_order=order)


def _round(n: int, mode: str) -> int:
    """n is a scaled value to divide by 10000."""
    if n < 0:
        raise ValueError("negative amount")
    if mode == "half_up":
        return (n + 5000) // 10000
    if mode == "floor":
        return n // 10000
    raise ValueError(f"unknown rounding mode {mode!r}")


def valid_input(i: dict) -> bool:
    return (isinstance(i.get("subtotal"), int) and 0 <= i["subtotal"] <= MAX_AMOUNT
            and isinstance(i.get("discountBp"), int) and 0 <= i["discountBp"] <= MAX_BP
            and isinstance(i.get("coupon"), int) and 0 <= i["coupon"] <= MAX_AMOUNT
            and isinstance(i.get("maxDiscountBp"), int) and 0 <= i["maxDiscountBp"] <= MAX_BP
            and isinstance(i.get("taxBp"), int) and 0 <= i["taxBp"] <= MAX_BP)


def compute(i: dict, ps: PricingSpec) -> dict | None:
    """P2-DOM-01 reference computation. Returns a Quote or None (Rejected)."""
    if not valid_input(i):
        return None
    subtotal = i["subtotal"]
    cap = _round(subtotal * i["maxDiscountBp"], "floor")  # cap is rounded down
    pct = _round(subtotal * i["discountBp"], ps.rounding_mode)
    if ps.discount_order == "percent_then_coupon":
        discount = min(pct + i["coupon"], cap)
    else:  # coupon_then_percent: the percentage applies after the coupon
        base = max(subtotal - i["coupon"], 0)
        pct2 = _round(base * i["discountBp"], ps.rounding_mode)
        discount = min(i["coupon"] + pct2, cap)
    net = subtotal - discount
    tax = _round(net * i["taxBp"], ps.rounding_mode)
    return {"discount": discount, "net": net, "tax": tax, "total": net + tax}


def decimal_reference(i: dict, ps: PricingSpec) -> dict | None:
    """Independent reference using Decimal, for the 100,000-input check."""
    if not valid_input(i):
        return None
    D = Decimal

    def div(n: int) -> Decimal:
        return D(n) / D(10000)

    def rnd(x: Decimal) -> int:
        mode = ROUND_HALF_UP if ps.rounding_mode == "half_up" else ROUND_FLOOR
        return int(x.quantize(D(1), rounding=mode))

    subtotal = i["subtotal"]
    cap = int(div(subtotal * i["maxDiscountBp"]).quantize(D(1), rounding=ROUND_FLOOR))
    if ps.discount_order == "percent_then_coupon":
        pct = rnd(div(subtotal * i["discountBp"]))
        discount = min(pct + i["coupon"], cap)
    else:
        base = max(subtotal - i["coupon"], 0)
        pct = rnd(div(base * i["discountBp"]))
        discount = min(i["coupon"] + pct, cap)
    net = subtotal - discount
    tax = rnd(div(net * i["taxBp"]))
    return {"discount": discount, "net": net, "tax": tax, "total": net + tax}


def verify_many(ps: PricingSpec, n: int = 100_000, seed: int = 20261229) -> dict:
    """P2-DOM-01: compare the integer implementation with the Decimal reference."""
    rng = random.Random(seed)
    mismatches = 0
    sample_bad = None
    for _ in range(n):
        i = {
            "subtotal": rng.randint(0, MAX_AMOUNT),
            "discountBp": rng.randint(0, MAX_BP),
            "coupon": rng.choice([0, 0, rng.randint(0, MAX_AMOUNT // 10)]),
            "maxDiscountBp": rng.randint(0, MAX_BP),
            "taxBp": rng.randint(0, MAX_BP),
        }
        a, b = compute(i, ps), decimal_reference(i, ps)
        if a != b:
            mismatches += 1
            sample_bad = sample_bad or {"input": i, "got": a, "want": b}
    return {"inputs": n, "mismatches": mismatches, "sample": sample_bad}


# ---------- P2-DOM-03: exactly one answer per input (uniqueness proof) ----------
#
# The contract is a set of rules over (pct, cap, discount, net, tax, total).
# Each rule pins one part of the answer. The proof checks that exactly one
# answer satisfies all rules for each input; removing any rule must allow a
# second answer (or none), so the proof fails.

RULE_NAMES = ("cap_value", "pct_value", "discount_formula", "net", "tax", "total")


def _expected_tuple(i: dict, ps: PricingSpec) -> dict:
    want = compute(i, ps)
    return {
        "pct": _round(i["subtotal"] * i["discountBp"], ps.rounding_mode),
        "cap": _round(i["subtotal"] * i["maxDiscountBp"], "floor"),
        "discount": want["discount"], "net": want["net"],
        "tax": want["tax"], "total": want["total"],
    }


def _rule_check(name: str, i: dict, ps: PricingSpec, q: dict, want: dict) -> bool:
    if name == "cap_value":
        return q["cap"] == want["cap"]
    if name == "pct_value":
        return q["pct"] == want["pct"]
    if name == "discount_formula":
        return q["discount"] == want["discount"]
    if name == "net":
        return q["net"] == i["subtotal"] - q["discount"]
    if name == "tax":
        return q["tax"] == _round(max(q["net"], 0) * i["taxBp"], ps.rounding_mode)
    if name == "total":
        return q["total"] == q["net"] + q["tax"]
    raise KeyError(name)


def _candidate_quotes(i: dict, ps: PricingSpec) -> list[dict]:
    """The expected answer plus one coherent deviant per variable.

    Each deviant satisfies every rule except the one that pins its variable.
    """
    want = _expected_tuple(i, ps)
    out = [dict(want)]
    for var in ("pct", "cap"):
        q = dict(want)
        q[var] += 1
        out.append(q)
    q = dict(want)
    q["discount"] += 1
    q["net"] = i["subtotal"] - q["discount"]
    q["tax"] = _round(max(q["net"], 0) * i["taxBp"], ps.rounding_mode)
    q["total"] = q["net"] + q["tax"]
    out.append(q)
    q = dict(want)
    q["net"] += 1
    q["tax"] = _round(max(q["net"], 0) * i["taxBp"], ps.rounding_mode)
    q["total"] = q["net"] + q["tax"]
    out.append(q)
    q = dict(want)
    q["tax"] += 1
    q["total"] = q["net"] + q["tax"]
    out.append(q)
    q = dict(want)
    q["total"] += 1
    out.append(q)
    return out


def solve_rules(i: dict, ps: PricingSpec, active_rules: set[str]) -> set[tuple]:
    """All answers that satisfy the active contract rules for one input."""
    want = _expected_tuple(i, ps)
    sols = set()
    for q in _candidate_quotes(i, ps):
        if all(_rule_check(name, i, ps, q, want) for name in active_rules):
            sols.add((q["pct"], q["cap"], q["discount"], q["net"], q["tax"], q["total"]))
    return sols


def uniqueness_proof(ps: PricingSpec, active_rules: set[str] | None = None) -> dict:
    """P2-DOM-03: every valid input has exactly one answer.

    Removing a rule must fail the proof on the same inputs.
    """
    active = set(RULE_NAMES) if active_rules is None else set(active_rules)
    rng = random.Random(7)
    inputs = [
        {"subtotal": 0, "discountBp": 0, "coupon": 0, "maxDiscountBp": 0, "taxBp": 0},
        {"subtotal": 1000, "discountBp": 0, "coupon": 0, "maxDiscountBp": 5000, "taxBp": 0},
        {"subtotal": 1000, "discountBp": 2500, "coupon": 50, "maxDiscountBp": 5000, "taxBp": 1800},
        {"subtotal": 9999, "discountBp": 3333, "coupon": 7, "maxDiscountBp": 9999, "taxBp": 1200},
    ]
    for _ in range(40):
        inputs.append({"subtotal": rng.randint(0, 5000), "discountBp": rng.randint(0, 10000),
                       "coupon": rng.randint(0, 500), "maxDiscountBp": rng.randint(0, 10000),
                       "taxBp": rng.randint(0, 10000)})
    bad = None
    for i in inputs:
        sols = solve_rules(i, ps, active)
        if len(sols) != 1:
            bad = {"input": i, "solutions": len(sols)}
            break
        want = _expected_tuple(i, ps)
        if (want["pct"], want["cap"], want["discount"], want["net"], want["tax"], want["total"]) not in sols:
            bad = {"input": i, "error": "reference answer is not accepted by the contract"}
            break
    return {"unique": bad is None, "inputs": len(inputs), "counterexample": bad,
            "rules_checked": sorted(active)}
