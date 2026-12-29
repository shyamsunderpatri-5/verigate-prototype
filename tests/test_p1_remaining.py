"""P1-SPEC-07, P1-DRAFT-06, P3-DAST-07, P3-DAST-08."""
import copy
import hashlib
import json
import os
import random
import sys

import pytest

import questions as picker
import vg
from verigate import approval, core, dast, drivers


def load():
    return vg.load("spec.yaml")


def make_store(tmp_path):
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


def answer_all(spec, qs):
    return ["allow" if vg.decide(spec, approval.normalise_case(q["case"])) else "deny"
            for q in qs]


def receipt_payload(spec, store, flow_result):
    return {
        "verdict": "verified", "exit_code": 0, "profile": "lite",
        "assurance": "advisory", "gates": [],
        "approval": approval.approval_receipt_payload(store, spec),
    }


# ------------------------------ P1-SPEC-07 --------------------------------

def test_second_reading_skipped_when_no_driver_is_recorded(tmp_path):
    store = make_store(tmp_path)
    spec = load()
    store.accept_draft(spec)
    flow = approval.ApprovalFlow(spec, store, profile="lite", rng=random.Random(1))
    res = flow.submit(answer_all(spec, flow.questions()))
    assert res["approved"] is True
    assert res["second_reading"] == "skipped"
    assert store.data["second_reading"] == "skipped"
    assert store.data["attempts"][-1]["second_reading"] == "skipped"
    payload = approval.approval_receipt_payload(store, spec)
    assert payload["second_reading"] == "skipped"
    core.validate_receipt({"schema": core.RECEIPT_VERSION,
                           "payload": receipt_payload(spec, store, res)})


def test_second_reading_prioritizes_disagreeing_rows_and_hides_draft_rules(tmp_path):
    store = make_store(tmp_path)
    spec = load()
    store.accept_draft(spec)
    pool = picker.choose(spec, 15)[1]
    target_shown = pool[10][0]
    target_case = approval.normalise_case(target_shown)
    target_key = picker.case_key(target_case)
    seen_prompts = []

    def reader(prompt):
        seen_prompts.append(prompt)
        cases = json.loads(prompt.split("Cases in order (JSON):\n", 1)[1].splitlines()[0])
        answers = []
        for shown in cases:
            c = approval.normalise_case(shown)
            ok = vg.decide(spec, c)
            if picker.case_key(c) == target_key:
                ok = not ok
            answers.append("allow" if ok else "deny")
        return json.dumps({"answers": answers})

    flow = approval.ApprovalFlow(spec, store, rng=random.Random(2),
                                 second_reader=reader, driver_name="cli")
    prompts = seen_prompts[0]
    # The English reading sees rule text and cases, never structured conditions or code.
    assert "editor" in prompts and "Cases in order" in prompts
    assert '"when"' not in prompts and "Role_" not in prompts and "module " not in prompts
    qs = flow.questions()
    rule_qs = [q for q in qs if q["kind"] == "rule"]
    assert rule_qs[0]["case_key"] == target_key, "disagreeing row must be asked first"
    res = flow.submit(answer_all(spec, qs))
    assert res["approved"] is True
    assert res["second_reading"]["status"] == "used"
    assert res["second_reading"]["driver"] == "cli"
    assert any(d["case_key"] == target_key for d in res["second_reading"]["disagreements"])
    assert store.data["second_reading"]["status"] == "used"
    payload = approval.approval_receipt_payload(store, spec)
    assert payload["second_reading"]["status"] == "used"
    core.validate_receipt({"schema": core.RECEIPT_VERSION,
                           "payload": receipt_payload(spec, store, res)})


def test_second_reading_bad_output_never_blocks_approval(tmp_path):
    store = make_store(tmp_path)
    spec = load()
    store.accept_draft(spec)

    def broken(prompt):
        return "not json at all"

    flow = approval.ApprovalFlow(spec, store, rng=random.Random(3),
                                 second_reader=broken, driver_name="acp")
    res = flow.submit(answer_all(spec, flow.questions()))
    assert res["approved"] is True
    assert res["second_reading"]["status"] == "invalid_response"
    # A configured driver that returns nothing is recorded as unavailable, not skipped.
    flow2 = approval.ApprovalFlow(spec, store, rng=random.Random(4),
                                  second_reader=lambda p: None, driver_name="api")
    res2 = flow2.submit(answer_all(spec, flow2.questions()))
    assert res2["approved"] is True and res2["second_reading"]["status"] == "unavailable"
    assert approval.parse_second_reading('{"answers":["allow","deny"]}', 2) == [True, False]


# ------------------------------ P1-DRAFT-06 -------------------------------

def test_cli_commands_match_prd_section_9(tmp_path):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    argv, stdin = drivers.cli_argv("codex", "PROMPT", scratch)
    assert argv == ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check",
                    "--ephemeral", "--ignore-user-config", "--ignore-rules", "-"]
    assert stdin == "PROMPT"
    argv, stdin = drivers.cli_argv("claude", "PROMPT", scratch)
    assert argv == ["claude", "-p", "--tools", "", "--strict-mcp-config"] and stdin == "PROMPT"
    argv, stdin = drivers.cli_argv("cursor", "PROMPT", scratch)
    assert argv == ["agent", "-p", "--mode", "ask", "--sandbox", "enabled", "--trust"]
    argv, stdin = drivers.cli_argv("gemini", "PROMPT", scratch)
    assert argv == ["gemini", "--approval-mode", "plan", "--sandbox"]
    argv, stdin = drivers.cli_argv("antigravity", "PROMPT", scratch)
    assert argv[:5] == ["agy", "--mode", "plan", "--sandbox", "--disable-slash-commands"]
    assert "--settings" in argv and "-p" in argv and argv[-1] == "PROMPT"
    assert stdin is None
    settings = scratch / "antigravity-deny.json"
    assert settings.is_file() and json.loads(settings.read_text())["permissions"]["deny"]
    argv, stdin = drivers.cli_argv("opencode", "PROMPT", scratch)
    assert argv == ["opencode", "run"] and stdin == "PROMPT"
    cfg = json.loads((scratch / "opencode.jsonc").read_text())
    assert cfg["permission"]["*"] == "deny"
    with pytest.raises(ValueError):
        drivers.cli_argv("unknown-agent", "PROMPT", scratch)


FAKE_CLI = r'''
import json, os, sys, time
mode, log = sys.argv[1], sys.argv[2]
data = sys.stdin.read() if mode != "hang" else ""
open(log, "w").write(json.dumps({"cwd": os.getcwd(), "files": os.listdir("."),
                                 "env": sorted(os.environ), "stdin": data}))
if mode == "hang":
    time.sleep(30)
if mode == "auth":
    sys.stderr.write("not signed in\n")
    sys.exit(2)
if mode == "empty":
    sys.exit(0)
print("module Impl {}")
'''


def _fake(tmp_path, mode, agent="codex", **kwargs):
    script = tmp_path / "fake_cli.py"
    if not script.exists():
        script.write_text(FAKE_CLI, encoding="utf-8")
    log = tmp_path / f"{mode}.json"
    exe = [sys.executable, str(script), mode, str(log)]
    return drivers.CliDriver(agent, executable=exe, **kwargs), log


def test_cli_missing_agent_falls_back_to_template(spec, tmp_path):
    drv = drivers.CliDriver("codex", executable=str(tmp_path / "not-an-agent.exe"))
    res = drv.draft(spec, "write Impl.dfy")
    assert res.driver == "cli" and res.origin == "template"
    assert "not found" in res.reason and "template used" in res.reason
    assert res.impl == drivers.template_impl(spec)


def test_cli_runs_in_empty_scratch_with_clean_env(spec, tmp_path, monkeypatch):
    monkeypatch.setenv("VERIGATE_TEST_SECRET_TOKEN", "do-not-pass")
    drv, log = _fake(tmp_path, "ok")
    res = drv.draft(spec, "write Impl.dfy")
    assert res.origin == "model" and res.impl.strip() == "module Impl {}"
    info = json.loads(log.read_text(encoding="utf-8"))
    assert "spec.yaml" not in info["files"]
    assert info["cwd"] != os.getcwd()
    assert "VERIGATE_TEST_SECRET_TOKEN" not in info["env"]
    assert info["stdin"] == "write Impl.dfy"


def test_cli_empty_stdout_falls_back_with_record(spec, tmp_path):
    drv, _ = _fake(tmp_path, "empty")
    res = drv.draft(spec, "write Impl.dfy")
    assert res.origin == "template" and res.reason
    assert "empty draft" in res.reason and "template used" in res.reason
    assert res.impl == drivers.template_impl(spec)


def test_cli_signed_out_falls_back_to_template(spec, tmp_path):
    drv, _ = _fake(tmp_path, "auth")
    res = drv.draft(spec, "write Impl.dfy")
    assert res.origin == "template"
    assert "exited 2" in res.reason and "template used" in res.reason
    assert res.impl == drivers.template_impl(spec)


def test_cli_hung_agent_falls_back_to_template(spec, tmp_path):
    drv, _ = _fake(tmp_path, "hang", timeout_s=1)
    res = drv.draft(spec, "write Impl.dfy")
    assert res.origin == "template"
    assert "timed out" in res.reason and "template used" in res.reason
    assert res.impl == drivers.template_impl(spec)


def test_cli_antigravity_large_prompt_falls_back(spec, tmp_path):
    drv, _ = _fake(tmp_path, "ok", agent="antigravity")
    res = drv.draft(spec, "x" * (drivers.ANTIGRAVITY_MAX_PROMPT_BYTES + 1))
    assert res.origin == "template" and "too large" in res.reason
    assert res.impl == drivers.template_impl(spec)


def test_second_reader_accepts_cli_acp_and_api_drivers():
    assert drivers.second_reader(None) is None
    cli = drivers.CliDriver("codex")
    assert callable(drivers.second_reader(cli))
    assert callable(drivers.second_reader(drivers.AcpDriver(["opencode", "acp"])))
    assert callable(drivers.second_reader(drivers.ApiDriver()))


# ------------------------------ P3-DAST-07 --------------------------------

def test_schemathesis_5xx_blocks_with_seed_and_curl(monkeypatch):
    calls = []

    def runner(url, seed):
        calls.append((url, seed))
        return [{"method": "POST", "path": "/documents", "status": 503,
                 "curl": "curl -X POST http://127.0.0.1:8000/documents"},
                {"method": "GET", "path": "/documents", "status": 200}]

    res = dast.schemathesis_check("http://127.0.0.1:8000/openapi.json", seed=42, runner=runner)
    assert res["exit_code"] == 1 and res["status"] == core.Status.FAIL
    assert calls == [("http://127.0.0.1:8000/openapi.json", 42)]
    f = res["findings"][0]
    assert f.rule_id == "VG8-5XX"
    assert "42" in f.message and "curl -X POST http://127.0.0.1:8000/documents" in f.message
    assert res["repros"][0]["seed"] == 42 and res["repros"][0]["status"] == 503
    # 4xx only does not block.
    ok = dast.schemathesis_check("http://127.0.0.1:8000/openapi.json", seed=1,
                                 runner=lambda u, s: [{"method": "GET", "path": "/x", "status": 404}])
    assert ok["exit_code"] == 0 and ok["findings"] == []
    # GraphQL schema URL is accepted.
    gql = dast.schemathesis_check("http://127.0.0.1:8000/graphql", seed=7,
                                  schema_kind="graphql", runner=lambda u, s: [])
    assert gql["exit_code"] == 0 and gql["schema_kind"] == "graphql"
    # Non-loopback targets are refused.
    assert dast.schemathesis_check("https://example.com/openapi.json", runner=runner)["exit_code"] == 3
    # Missing external binary gives INCONCLUSIVE, never a pass.
    monkeypatch.setattr("shutil.which", lambda name: None)
    absent = dast.schemathesis_check("http://127.0.0.1:8000/openapi.json")
    assert absent["exit_code"] == 3 and absent["status"] == core.Status.INCONCLUSIVE
    # A failing run is inconclusive.
    def boom(url, seed):
        raise RuntimeError("bad report")
    assert dast.schemathesis_check("http://127.0.0.1:8000/openapi.json", runner=boom)["exit_code"] == 3


# ------------------------------ P3-DAST-08 --------------------------------

def test_nuclei_pinned_flags_matches_and_pins(tmp_path, monkeypatch):
    tdir = tmp_path / "templates"
    tdir.mkdir()
    (tdir / "a.yaml").write_text("id: x", encoding="utf-8")
    seen = {}

    def runner(target, templates, args):
        seen.update(target=target, args=list(args))
        return [{"template-id": "verigate-5xx", "info": {"severity": "high"},
                 "matched-at": "http://127.0.0.1:8000/x"}]

    res = dast.nuclei_check("http://127.0.0.1:8000", str(tdir), runner=runner)
    assert res["exit_code"] == 1 and res["findings"][0].rule_id == "VG8-NUCLEI"
    args = res["command"]
    assert seen["args"] == args
    assert "-disable-update-check" in args and "-no-interactsh" in args
    assert "-update-templates" not in args and "-interactsh-url" not in args
    # No matches passes.
    ok = dast.nuclei_check("http://127.0.0.1:8000", str(tdir), runner=lambda t, d, a: [])
    assert ok["exit_code"] == 0 and ok["findings"] == []
    # Unpinned template set is refused.
    unpinned = dast.nuclei_check("http://127.0.0.1:8000", str(tdir), pinned=False)
    assert unpinned["exit_code"] == 1
    # A changed template fails the pin check; a matching hash passes.
    bad = dast.nuclei_check("http://127.0.0.1:8000", str(tdir), runner=runner,
                            pin_manifest={"a.yaml": "0" * 64})
    assert bad["exit_code"] == 1 and "pin mismatch" in bad["findings"][0].message
    good_hash = hashlib.sha256(b"id: x").hexdigest()
    good = dast.nuclei_check("http://127.0.0.1:8000", str(tdir), runner=lambda t, d, a: [],
                             pin_manifest={"a.yaml": good_hash})
    assert good["exit_code"] == 0
    # Missing binary and broken run give INCONCLUSIVE, never a pass.
    monkeypatch.setattr("shutil.which", lambda name: None)
    absent = dast.nuclei_check("http://127.0.0.1:8000", str(tdir))
    assert absent["exit_code"] == 3 and absent["status"] == core.Status.INCONCLUSIVE
    # Default runner path with a missing templates directory is inconclusive too.
    monkeypatch.setattr("shutil.which", lambda name: "nuclei")
    missing_dir = dast.nuclei_check("http://127.0.0.1:8000", str(tmp_path / "none"))
    assert missing_dir["exit_code"] == 3

    def boom(t, d, a):
        raise RuntimeError("bad report")

    assert dast.nuclei_check("http://127.0.0.1:8000", str(tdir), runner=boom)["exit_code"] == 3
