"""P3-CI-01 to P3-CI-03: CI trust and merge gate."""
from __future__ import annotations

import os

PROTECTED_FILES = ("spec.yaml", "verigate.toml", ".github/workflows/verigate.yml")
MODEL_ENV = ("VERIGATE_LLM_CREDENTIAL", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY")


def protected_inputs(base: dict[str, str], pull_request: dict[str, str]) -> dict:
    """P3-CI-01: in ci, spec, policy and workflow are read from the protected base branch.

    A pull request that edits any of them is judged by the old version.
    """
    inputs = {}
    changed = []
    for name in PROTECTED_FILES:
        base_value = base.get(name)
        inputs[name] = base_value
        if name in pull_request and pull_request.get(name) != base_value:
            changed.append(name)
    return {"inputs": inputs, "changed_in_pr": changed, "ignored_pr_edits": changed}


def spec_changed(base_spec, pr_spec) -> bool:
    return base_spec != pr_spec


def check_code_owner_review(*, author: str, reviews: list[dict], owners: list[str],
                            approval_block: dict | None = None) -> dict:
    """P3-CI-02: a changed spec needs a code-owner review from someone other than the author.

    An approval block written by the agent has no effect.
    """
    valid = [r for r in reviews
             if r.get("approved") and r.get("reviewer") in owners and r.get("reviewer") != author]
    if valid:
        return {"ok": True, "reviewer": valid[0]["reviewer"]}
    return {"ok": False, "status": "blocked",
            "reason": "a changed spec needs a code-owner review from someone other than the author",
            "agent_approval_ignored": approval_block is not None,
            "exit_code": 1}


def ci_policy(policy: dict, env: dict | None = None) -> dict:
    """P3-CI-03: the ci merge gate uses no model and ignores the draft settings."""
    env = os.environ if env is None else env
    warnings = []
    if any(env.get(k) for k in MODEL_ENV):
        warnings.append("a model credential is set in ci; it is ignored and no model is called")
    # The draft section has no effect in ci.
    clean = {k: v for k, v in policy.items() if k != "draft"}
    clean["profile"] = "ci"
    return {"policy": clean, "draft_ignored": True, "warnings": warnings,
            "model_called": False}


def run_ci_check(policy: dict, check_fn, env: dict | None = None) -> dict:
    """Run the judge in ci mode. check_fn is a pure, offline function."""
    ci = ci_policy(policy, env)
    result = check_fn(ci["policy"])
    result = dict(result)
    result["ci"] = {"draft_ignored": True, "model_called": False,
                    "warnings": ci["warnings"]}
    return result
