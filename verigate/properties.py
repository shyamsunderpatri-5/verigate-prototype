"""P2-PBT-01: property tests derived from invariants and rules.

Hypothesis-style generation with a fixed seed. The properties exercise the
host code path (the caller that builds Principal/Resource and calls
decide), so a host that swaps owner and user IDs is caught.
"""
from __future__ import annotations

import itertools
import random

import vg


def generate_cases(spec: dict, n: int = 100, seed: int = 20261229) -> list[dict]:
    v = spec["vocabulary"]
    flags = v["principal_flags"] + v["resource_flags"]
    rng = random.Random(seed)
    roles = v["roles"]
    out = []
    for _ in range(n):
        chosen = rng.sample(roles, rng.randint(0, len(roles)))
        c = {"action": rng.choice(v["actions"]), "roles": set(chosen),
             "same_tenant": rng.choice([True, False]), "is_owner": rng.choice([True, False])}
        for f in flags:
            c[f] = rng.choice([True, False])
        # Run with distinct ids so a swapped owner/user is visible.
        c["_principal_id"] = rng.randint(1000, 9999)
        c["_principal_tenant"] = rng.randint(20, 29)
        c["_resource_owner"] = c["_principal_id"] if c["is_owner"] else rng.randint(500, 999)
        c["_resource_tenant"] = c["_principal_tenant"] if c["same_tenant"] else rng.randint(30, 39)
        out.append(c)
    return out


def properties(spec: dict) -> list[dict]:
    """Properties derived from invariants and from allow/deny rules."""
    props = []
    for inv in spec["invariants"]:
        props.append({"name": f"invariant {inv['id']}", "when": inv["when"],
                      "expected": inv["kind"] == "always_allow"})
    for side in ("allow", "deny"):
        for rule in spec["rules"][side]:
            props.append({"name": f"rule {rule['id']} ({side})", "when": rule["when"],
                          "expected": side == "allow",
                          "unless_deny": side == "allow"})
    return props


def _matches(when: dict, c: dict) -> bool:
    return vg.match(when, c)


def run_property_tests(spec: dict, host_decide, n: int = 200, seed: int = 20261229) -> dict:
    """Run generated cases against the host code.

    ``host_decide(case)`` returns a bool decision (or raises). A property
    fails when the host decision differs from the expected value. For an
    allow rule, matching deny rules override the expectation only when the
    property says the case is unconstrained (``unless_deny``), so we check
    the full spec expectation for rule properties.
    """
    cases = generate_cases(spec, n=n, seed=seed)
    failures = []
    checked = 0
    for c in cases:
        expected = vg.decide(spec, c)
        # Check invariants first: they must hold whatever the rules say.
        for inv in spec["invariants"]:
            if _matches(inv["when"], c):
                want = inv["kind"] == "always_allow"
                checked += 1
                try:
                    got = bool(host_decide(c))
                except Exception as exc:
                    failures.append({"property": f"invariant {inv['id']}", "case": vg.show(c),
                                     "error": repr(exc)})
                    continue
                if got != want:
                    failures.append({"property": f"invariant {inv['id']}", "case": vg.show(c),
                                     "got": "allow" if got else "deny",
                                     "expected": "allow" if want else "deny"})
        # Also compare with the spec decision for every rule that matches,
        # so the property is derived from the rules (and catches a host that
        # computes ownership wrongly).
        for side in ("allow", "deny"):
            for rule in spec["rules"][side]:
                if _matches(rule["when"], c):
                    checked += 1
                    try:
                        got = bool(host_decide(c))
                    except Exception as exc:
                        failures.append({"property": f"rule {rule['id']}", "case": vg.show(c),
                                         "error": repr(exc)})
                        continue
                    if got != expected:
                        failures.append({"property": f"rule {rule['id']}", "case": vg.show(c),
                                         "got": "allow" if got else "deny",
                                         "expected": "allow" if expected else "deny"})
        if len(failures) >= 5:
            break
    return {"properties_checked": checked, "cases": len(cases), "failures": failures,
            "passed": not failures}


def host_reference(spec: dict, decide):
    """A correct host: builds ids from the case and calls the package decide."""
    def host(case: dict) -> bool:
        v = spec["vocabulary"]
        c = dict(case)
        c["_pid"] = c.get("_principal_id", 1)
        c["_pt"] = c.get("_principal_tenant", 1)
        c["_ro"] = c.get("_resource_owner", 2)
        c["_rt"] = c.get("_resource_tenant", 2)
        c["same_tenant"] = c["_pt"] == c["_rt"]
        c["is_owner"] = c["_pid"] == c["_ro"]
        return bool(decide(c))
    return host


def host_swapped_owner(spec: dict, decide):
    """A buggy host: compares the owner id with the wrong identifier."""
    def host(case: dict) -> bool:
        c = dict(case)
        c["same_tenant"] = c.get("_principal_tenant", 1) == c.get("_resource_tenant", 1)
        # Bug: compares the resource owner with the user's tenant, not the user's id.
        c["is_owner"] = c.get("_resource_owner", 2) == c.get("_principal_tenant", 1)
        return bool(decide(c))
    return host
