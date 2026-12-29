"""Phase 3: isolation, CI trust, standards, DAST, mutation, TypeScript."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import vg
from verigate import ci, core, dast, isolation, mutation, standards, ts_target


# ------------------------------ isolation (P3-ISO) ------------------------

def test_judge_container_is_rootless_read_only_no_network():
    cmd = isolation.judge_container_command("verigate/judge:1", ["verigate", "check"])
    assert "--read-only" in cmd and "--network" in cmd
    assert cmd[cmd.index("--network") + 1] == "none"
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "--user" in cmd and "--security-opt" in cmd
    assert "--privileged" not in cmd
    app = isolation.app_container_command("app:1", ["uvicorn", "app:main"])
    assert app[1:4] != cmd[1:4] or "--network" in app


def test_escape_mounts_and_network_are_refused():
    assert isolation.validate_mounts(["/var/run/docker.sock:/var/run/docker.sock"])
    assert isolation.validate_mounts(["/:/host"])
    assert isolation.validate_mounts(["C:\\:/host"])
    assert isolation.validate_mounts(["../outside"])
    assert isolation.validate_mounts(["/judge/scratch:/scratch"]) == []
    assert isolation.assert_no_default_route([{"name": "eth0", "routes": "10.0.0.0/24"}])
    assert not isolation.assert_no_default_route([{"name": "eth0", "default": True}])


def test_ci_requires_container_lite_records_none():
    ci_res = isolation.check_isolation("ci", runtime=None)
    assert ci_res["exit_code"] == 3 and ci_res["status"] == core.Status.INCONCLUSIVE
    ok = isolation.check_isolation("ci", runtime="docker")
    assert ok["exit_code"] == 0 and ok["assurance"] == "isolated"
    lite = isolation.check_isolation("lite", runtime=None, sandbox="none")
    assert lite["exit_code"] == 0 and lite["sandbox"] == "none" and lite["assurance"] == "advisory"


def test_airgap_network_stage_pins_hash_and_date():
    stage = isolation.network_stage({"osv-db": b"db-bytes"})
    assert stage["network_removed"] is True
    pin = stage["pins"]["osv-db"]
    assert len(pin["sha256"]) == 64 and pin["fetched_at"]
    assert isolation.airgap_ok(stage)["ok"] is True
    # Missing database -> exit 3.
    assert isolation.airgap_ok({})["exit_code"] == 3
    # Expired database -> exit 3.
    old = isolation.airgap_ok(stage, now=time.time() + 30 * 86400)
    assert old["exit_code"] == 3 and "expired" in old["reason"]


def test_app_hooks_missing_seed_or_login_gives_exit_3():
    good = {"app": {"start_command": "uvicorn app:main", "seed_command": "python -m seed",
                    "login_hook": "hooks:login"}}
    assert isolation.validate_app_hooks(good)["exit_code"] == 0
    for key in ("seed_command", "login_hook"):
        bad = {"app": {k: v for k, v in good["app"].items() if k != key}}
        res = isolation.validate_app_hooks(bad)
        assert res["exit_code"] == 3 and res["status"] == core.Status.INCONCLUSIVE


def test_migrations_ephemeral_and_failing_migration_blocks():
    files = {"001.sql": "CREATE TABLE t(id int);"}
    assert isolation.run_migrations(files)["exit_code"] == 3  # no database -> inconclusive

    def fail(path, sql):
        raise RuntimeError("syntax error")

    res = isolation.run_migrations(files, apply_fn=fail)
    assert res["exit_code"] == 1 and res["findings"][0].rule_id == "VG7-MIGRATION"
    ok = isolation.run_migrations(files, apply_fn=lambda p, s: None)
    assert ok["exit_code"] == 0


def test_rls_non_owner_without_bypassrls_and_zero_other_rows():
    assert not isolation.check_rls_role({"owner": True})["ok"]
    assert not isolation.check_rls_role({"bypassrls": True})["ok"]
    assert isolation.check_rls_role({"name": "app_test"})["ok"]
    assert isolation.check_tenant_rows(0, 0, 0)["exit_code"] == 0
    bad = isolation.check_tenant_rows(1)
    assert bad["exit_code"] == 1 and bad["finding"].rule_id == "VG7-TENANT"
    rep = isolation.mysql_report()
    assert "no native row security" in rep["note"] and rep["exit_code"] == 3


# ------------------------------ CI trust (P3-CI) --------------------------

def test_ci_reads_spec_policy_workflow_from_protected_base():
    base = {"spec.yaml": "base-spec", "verigate.toml": "base-policy",
            ".github/workflows/verigate.yml": "base-workflow"}
    pr = {"spec.yaml": "agent-changed-spec", "verigate.toml": "base-policy",
          ".github/workflows/verigate.yml": "base-workflow"}
    res = ci.protected_inputs(base, pr)
    assert res["inputs"]["spec.yaml"] == "base-spec"
    assert res["changed_in_pr"] == ["spec.yaml"]
    assert res["ignored_pr_edits"] == ["spec.yaml"]


def test_changed_spec_needs_code_owner_review_and_agent_block_ignored():
    owners = ["asha", "ravi"]
    self_review = [{"reviewer": "dev", "approved": True}]
    res = ci.check_code_owner_review(author="dev", reviews=self_review, owners=owners,
                                     approval_block={"approved_by": "agent"})
    assert res["ok"] is False and res["exit_code"] == 1 and res["agent_approval_ignored"] is True
    owner_self = [{"reviewer": "asha", "approved": True}]
    assert ci.check_code_owner_review(author="asha", reviews=owner_self, owners=owners)["ok"] is False
    owner_other = [{"reviewer": "ravi", "approved": True}]
    assert ci.check_code_owner_review(author="asha", reviews=owner_other, owners=owners)["ok"] is True
    rejected = [{"reviewer": "ravi", "approved": False}]
    assert ci.check_code_owner_review(author="asha", reviews=rejected, owners=owners)["ok"] is False


def test_ci_ignores_draft_settings_and_never_calls_a_model():
    policy = {"schema": "verigate/policy@1", "profile": "auto",
              "draft": {"mode": "api", "max_retries": 5}}
    res = ci.ci_policy(policy, env={"ANTHROPIC_API_KEY": "x"})
    assert "draft" not in res["policy"] and res["draft_ignored"] is True
    assert res["warnings"] and res["model_called"] is False
    run = ci.run_ci_check(policy, lambda p: {"exit_code": 0}, env={})
    assert run["ci"]["model_called"] is False and run["ci"]["draft_ignored"] is True


# ------------------------------ standards (P3-STD) ------------------------

def test_rule_mapping_covers_cwe_owasp_with_editions():
    m = standards.map_rule("VG4-SECRET")
    assert m["cwe"] == ["CWE-798"]
    assert "A07:2025" in m["owasp_top10"]["ids"] and m["owasp_top10"]["edition"] == "2025"
    assert "API2:2023" in m["owasp_api"]["ids"] and m["owasp_api"]["edition"] == "2023"
    for rule_id in core.RULE_META:
        mapped = standards.map_rule(rule_id)
        assert mapped["known"] is True
        assert mapped["cwe"] or mapped["owasp_top10"]["ids"] or mapped["owasp_api"]["ids"] or mapped["note"] == "none"
    unknown = standards.map_rule("VGX-UNKNOWN")
    assert unknown["known"] is False and unknown["note"].startswith("none")


def test_sarif_2_1_0_has_lines_and_stable_fingerprints(tmp_path):
    f1 = core.finding("VG4-SECRET", "critical", "Possible credential", path="src/app.py", line=3, order=1)
    f2 = core.finding("VG4-SECRET", "critical", "Possible credential", path="src/app.py", line=30, order=1)
    sarif = standards.to_sarif([f1], version="1.1.0")
    standards.validate_sarif(sarif)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "verigate"
    r = sarif["runs"][0]["results"][0]
    assert r["ruleId"] == "VG4-SECRET" and r["level"] == "error"
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    # Fingerprint survives a line move.
    sarif2 = standards.to_sarif([f2])
    assert r["partialFingerprints"] == sarif2["runs"][0]["results"][0]["partialFingerprints"]
    assert r["properties"]["status"] in ("fail", "pass", "dispute", "inconclusive", "requires_attestation", "skipped")


def test_cyclonedx_sbom_covers_app_and_toolchain():
    sbom = standards.build_sbom("document-access", "1.0.0",
                                [{"name": "pyyaml", "version": "6.0", "ecosystem": "pypi"}],
                                [{"name": "dafny", "version": "4.11.0", "ecosystem": "generic",
                                  "sha256": "a" * 64}, {"name": "opengrep", "version": "2.2.0"}])
    standards.validate_sbom(sbom)
    assert len(sbom["components"]) == 3
    names = {c["name"] for c in sbom["components"]}
    assert {"pyyaml", "dafny", "opengrep"} <= names
    assert any(c.get("hashes") for c in sbom["components"])


def test_signed_ci_receipt_fails_on_changed_byte_repo_or_commit():
    payload = {"verdict": "verified", "exit_code": 0, "profile": "ci", "assurance": "isolated",
               "gates": [{"id": "proof", "status": "pass"}]}
    receipt = standards.sign_receipt(payload, repo="org/repo", commit="abc123", key="k" * 32)
    assert standards.verify_signed_receipt(receipt, repo="org/repo", commit="abc123", key="k" * 32)
    # One changed byte.
    tampered = json.loads(json.dumps(receipt))
    tampered["payload"]["verdict"] = "blocked"
    assert not standards.verify_signed_receipt(tampered, repo="org/repo", commit="abc123", key="k" * 32)
    # Another repository.
    assert not standards.verify_signed_receipt(receipt, repo="org/other", commit="abc123", key="k" * 32)
    # Another commit.
    assert not standards.verify_signed_receipt(receipt, repo="org/repo", commit="def456", key="k" * 32)
    # Wrong key.
    assert not standards.verify_signed_receipt(receipt, repo="org/repo", commit="abc123", key="z" * 32)


# ------------------------------ DAST (P3-DAST) ----------------------------

ALICE = {"name": "alice", "id": "alice", "tenant": 1, "roles": ["editor"]}
CAROL = {"name": "carol", "id": "carol", "tenant": 1, "roles": ["editor"]}
BOB = {"name": "bob", "id": "bob", "tenant": 2, "roles": ["editor"]}
USERS = {"owner": ALICE, "same_tenant": CAROL, "other_tenant": BOB}
DOC = {"id": "doc1", "owner": "alice", "tenant": 1, "locked": False, "suspended": False}


def _server(buggy: bool):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _user(self):
            name = self.headers.get("X-User")
            return {u["name"]: u for u in (ALICE, CAROL, BOB)}.get(name)

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check(self, action):
            user = self._user()
            if not user:
                return self._send(401, {"error": "auth"})
            if buggy:
                return self._send(200, {"ok": True, "id": DOC["id"]})
            if user["tenant"] != DOC["tenant"]:
                return self._send(404, {"error": "not found"})
            if action == "edit" and user["id"] != DOC["owner"]:
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"ok": True, "id": DOC["id"]})

        def do_GET(self):
            if self.path == "/documents":
                user = self._user()
                if not user:
                    return self._send(401, {"error": "auth"})
                rows = [{"id": DOC["id"], "tenant": DOC["tenant"]}]
                if not buggy:
                    rows = [r for r in rows if r["tenant"] == user["tenant"]]
                return self._send(200, rows)
            return self._check("read")

        def do_PATCH(self):
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
            return self._check("edit")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_dast_target_guard_and_redirects():
    assert dast.check_target("http://127.0.0.1:8000/docs")["ok"]
    assert dast.check_target("http://localhost:8000")["ok"]
    assert not dast.check_target("https://example.com/docs")["ok"]
    assert not dast.check_target("http://app.internal/docs",
                                 resolver=lambda h, p: [(2, 1, 6, "", ("10.0.0.5", 0))])["ok"]
    assert not dast.check_redirect("http://127.0.0.1:8000/a", "https://evil.example/x")["ok"]
    assert dast.check_redirect("http://127.0.0.1:8000/a", "/b")["ok"]


def test_i01_buggy_app_blocked_fixed_app_clean(spec):
    routes = [r for r in spec["surface"]["routes"] if r["method"] in ("GET", "PATCH")]
    # Buggy app: User B can read and patch User A's document over HTTP.
    srv, url = _server(buggy=True)
    try:
        res = dast.run_identity_probes(dast.http_client(url), spec, USERS, DOC, routes)
        assert res["exit_code"] == 1
        assert all(f.rule_id == "VG8-BOLA" for f in res["findings"]) and res["findings"]
        assert res["replay"], "a blocked case must come with a two-request replay"
        assert res["replay"][0]["first_request"]["identity"] == "alice"
        # List route leak is also found.
        leaks = dast.check_list_leak(dast.http_client(url), [{"method": "GET", "path": "/documents"}],
                                     USERS, [DOC])
        assert any(f.rule_id == "VG8-LEAK" for f in leaks)
    finally:
        srv.shutdown()
    # Fixed app: zero findings.
    srv, url = _server(buggy=False)
    try:
        res2 = dast.run_identity_probes(dast.http_client(url), spec, USERS, DOC, routes)
        assert res2["exit_code"] == 0 and res2["findings"] == []
        assert dast.check_list_leak(dast.http_client(url), [{"method": "GET", "path": "/documents"}],
                                    USERS, [DOC]) == []
    finally:
        srv.shutdown()


def test_missing_openapi_route_reported_and_optional_tools_inconclusive():
    missing = dast.check_openapi([{"method": "GET", "path": "/hidden", "file": "app.py"}],
                                 {"paths": {"/documents": {}}})
    assert [f.rule_id for f in missing] == ["VG8-SCHEMA"]
    assert dast.schemathesis_check("http://127.0.0.1/openapi.json")["exit_code"] == 3
    assert dast.nuclei_check("http://127.0.0.1:8000", "/templates", pinned=False)["exit_code"] == 1
    pinned = dast.nuclei_check("http://127.0.0.1:8000", "/templates", pinned=True)
    assert pinned["exit_code"] == 3 or "command" in pinned


# ------------------------------ mutation (P3-MUT) -------------------------

SRC = '''def add(a, b):
    if a == b:
        return 0
    return a + b
'''


def _run_tests(files, weak=False):
    ns = {}
    exec(compile(files["mod.py"], "mod.py", "exec"), ns)
    add = ns["add"]
    if weak:
        return add(0, 0) == 0  # does not exercise the unequal branch
    return add(1, 2) == 3 and add(2, 2) == 0


def test_host_mutation_score_strong_vs_weak_tests():
    strong = mutation.mutation_score({"mod.py": SRC}, ["mod.py"], lambda f: _run_tests(f))
    assert strong["total"] >= 1 and strong["ok"] and strong["score"] == 1.0
    weak = mutation.mutation_score({"mod.py": SRC}, ["mod.py"], lambda f: _run_tests(f, weak=True))
    assert not weak["ok"] and weak["findings"][0].rule_id == "VG9-MUTATION"
    # Equivalents are excluded.
    excl = {f"mod.py:{i}" for i in range(10)}
    none = mutation.mutation_score({"mod.py": SRC}, ["mod.py"], lambda f: _run_tests(f),
                                   equivalents=excl)
    assert none["total"] == 0 and none["ok"]


def test_integration_tests_pass_under_mutated_rule_reported_untested(spec):
    viewer_read = {"action": "read", "roles": {"viewer"}, "same_tenant": True, "is_owner": False,
                   "suspended": False, "locked": False}
    admin_delete_own = {"action": "delete", "roles": {"admin"}, "same_tenant": True,
                        "is_owner": False, "suspended": False, "locked": False}
    tests = {"delete route": [(admin_delete_own, True)]}
    res = mutation.spec_rule_mutant_scoring(spec, tests)
    assert res["complete"] is False
    assert res["untested"] and res["findings"][0].rule_id == "VG9-MUTATION"
    # A route test that pins the rule behavior catches all mutants of interest.
    read_cases = [(viewer_read, True),
                  (dict(viewer_read, same_tenant=False), False),
                  (dict(viewer_read, roles=set()), False)]
    res2 = mutation.spec_rule_mutant_scoring(spec, {"read route": read_cases})
    assert any(u["target"] == "read route" for u in res2["untested"]), \
        "some single-rule mistake must still pass the thin route tests"


# ------------------------------ TypeScript target (P3-TS) -----------------

def test_typescript_target_runs_and_has_no_dafny_in_public_api(spec, tmp_path):
    out = ts_target.write_ts_package(spec, tmp_path / "ts")
    src = (out / "verigate.ts").read_text(encoding="utf-8")
    assert "Dafny" not in src and "_dafny" not in src
    assert "export function decide" in src and "export interface Principal" in src
    node = ts_target.shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    res = ts_target.run_ts_suite(spec, tmp_path / "ts2")
    assert res["status"] == "pass", res.get("stderr") or res.get("stdout")
    assert "node" not in res["pending_tools"]
