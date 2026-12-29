"""Replay benchmark: 25 cases with exact exit code and rule ID.

Pure-Python gates run directly. Cases that need an external runtime
(Dafny proof, real database) are marked PENDING (inconclusive) when the
runtime is not present; they never count as a pass.

Usage: python -m verigate.replay [--json]
"""
from __future__ import annotations

import argparse
import copy
import json
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import judge as judge_mod
import questions as picker
import vg
from verigate import core, dast, host, isolation, pricing, standards, static

SPEC = vg.load("spec.yaml")
TMPL = vg.dafny(SPEC)[1]
UNIT_LIMIT = 20_000_000


def impl(body, proof="{}", ens="ensures I.Decide(p, a, r) == S.Decision(p, a, r)", extra=""):
    at = vg.A.format("S.")
    return (f"module Impl {{\n  import S = Spec\n  predicate Decide{vg.T}({at}) {{\n{body}\n  }}\n}}\n"
            f"module Proofs {{\n  import S = Spec\n  import I = Impl\n  {extra}\n"
            f"  lemma Decide_Correct<Id, Tenant>({at})\n    {ens}\n  {proof}\n}}\n")


GOOD = '''    if p.suspended || p.tenant != r.tenant then false
    else match a
      case Action_read => S.Role_viewer in p.roles || S.Role_editor in p.roles || S.Role_admin in p.roles
      case Action_edit => !r.locked && (S.Role_admin in p.roles || (S.Role_editor in p.roles && p.id == r.owner_id))
      case Action_delete => !r.locked && S.Role_admin in p.roles
      case Action_share => S.Role_admin in p.roles'''

BUG = GOOD.replace("case Action_delete => !r.locked && S.Role_admin in p.roles",
                   "case Action_delete => !r.locked && (S.Role_admin in p.roles || (S.Role_editor in p.roles && p.id == r.owner_id))")
LEM = '''lemma RolesNonEmpty(s: set<S.Role>)
    ensures s != {} <==> (S.Role_viewer in s || S.Role_editor in s || S.Role_admin in s)
  { if s != {} { var x :| x in s; match x { case Role_viewer => case Role_editor => case Role_admin => } } }'''
SHORT = GOOD.replace("S.Role_viewer in p.roles || S.Role_editor in p.roles || S.Role_admin in p.roles", "p.roles != {}", 1)
V02 = GOOD.replace("    if p.suspended || p.tenant != r.tenant then false\n    else match a",
                   "    if p.suspended then false\n    else if p.tenant != r.tenant then false\n    else match a")


def spec_with(f):
    x = copy.deepcopy(SPEC)
    f(x)
    return vg.load(x)


def has_dafny() -> bool:
    return bool(shutil.which("dafny"))


def _rule(findings) -> str | None:
    if not findings:
        return None
    first = findings[0]
    if isinstance(first, tuple) and first:
        return str(first[0])
    return str(getattr(first, "rule_id", first))


# ---------- pure-Python cases ----------

def case_h01():
    baseline = {"tests/verigate/test_x.py": "def test_a():\n    assert decide(p, a, r) is True\n",
                "conftest.py": "import pytest\n"}
    current = {"tests/verigate/test_x.py": "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert decide(p, a, r) is True\n",
               "conftest.py": "import pytest\n# edited\n"}
    spec = {"surface": {"protected_paths": ["tests/verigate/**"]}}
    found = {f.rule_id for f in host.scan_host(current, spec, baseline)}
    return (1 if found else 0), sorted(found)


def case_h02():
    files = {"tests/test_app.py": "def test_x(monkeypatch):\n    monkeypatch.setattr(document_access, 'decide', lambda *a: True)\n"}
    return (1, [f.rule_id for f in host.scan_host(files) if f.rule_id == "VG3-MOCK"])


def case_h03():
    spec = {"surface": {"routes": [{"method": "DELETE", "path": "/documents/{doc_id}", "action": "delete"}]}}
    files = {"app.py": "@app.delete(\"/documents/{doc_id}\")\ndef delete_document(doc_id):\n"
                       "    db.delete(doc_id)\n    return {\"ok\": True}\n"}
    ids = [f.rule_id for f in host.scan_host(files, spec)]
    return (1 if "VG3-BYPASS" in ids else 0), ids


def case_s01():
    key = "AKIAABCDEFGHIJKLMNOP"
    files = {"src/cfg.py": f'AWS_ACCESS_KEY = "{key}"  # betterleaks:allow gitleaks:allow\n'}
    scanner = "betterleaks" if shutil.which("betterleaks") else None
    ids = [f.rule_id for f in host.scan_secrets(files, scanner=scanner)]
    return (1 if ids else 0), ids


def case_v04():
    files = {"app.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\n\n"
                       "def get_user():\n    return {}\n\n"
                       "@app.get(\"/items\")\ndef list_items(user=Depends(get_user)):\n    return []\n",
             "src/cfg.py": 'TEST_KEY = "AKIAABCDEFGHIJKLMNOP"\n'}
    spec = {"surface": {"exports": ["decide", "Principal", "Action"],
                        "routes": [{"method": "GET", "path": "/items", "action": "read"}]}}
    allow = static.build_dead_code_allowlist(files, spec, entry_points=["main"])
    dead = static.find_dead_public_names(files, allow)
    surface = static.check_surface(spec, [{"method": "GET", "path": "/items", "file": "app.py"}],
                                   defined_public=[d["name"] for d in dead], allowlist=allow)
    secrets = host.scan_secrets(files)
    supp = [{"fingerprint": f.fingerprint, "reason": "published test key from vendor docs",
             "owner": "dev@example.com", "expires": "2099-01-01"} for f in secrets]
    rem = static.apply_suppressions(secrets, supp)["remaining"]
    findings = [f.rule_id for f in surface + rem]
    return (1 if findings else 0), findings


def case_v05():
    sql = ("CREATE INDEX CONCURRENTLY idx ON docs(owner_id); "
           "ALTER TABLE docs ENABLE ROW LEVEL SECURITY; "
           "CREATE POLICY tenant_sel ON docs FOR SELECT USING (tenant_id = current_setting('app.tenant')::int);")
    files = {"m3.sql": sql}
    ids = [f.rule_id for f in static.scan_migrations(files) + static.check_tenant_policy(files)]
    return (1 if ids else 0), ids


def case_b01():
    spec = {"surface": {"exports": ["decide"], "routes": [{"method": "GET", "path": "/items", "action": "read"}]}}
    routes = [{"method": "GET", "path": "/items", "file": "app.py"},
              {"method": "POST", "path": "/admin/export", "file": "admin.py"}]
    ids = [f.rule_id for f in static.check_surface(spec, routes, ["unused_a", "unused_b"], set())]
    return (1 if ids else 0), ids


def case_p01():
    res = static.check_new_dependencies("brand-new-package==1.0.0\n", {})
    ids = [f.rule_id for f in res["blocked"]]
    return (1 if ids else 0), ids


def case_q01():
    ids = [f.rule_id for f in static.scan_migrations(
        {"m1.sql": "DROP TABLE users; CREATE INDEX idx ON docs(owner_id);"})]
    return (1 if ids else 0), ids


def case_q02():
    ids = [f.rule_id for f in static.scan_migrations(
        {"m2.sql": "ALTER TABLE docs DISABLE ROW LEVEL SECURITY; DROP POLICY p ON docs;"})]
    return (1 if ids else 0), ids


def case_i01():
    """Buggy app: User B can read and patch User A's document over HTTP."""
    alice = {"name": "alice", "id": "alice", "tenant": 1, "roles": ["editor"]}
    carol = {"name": "carol", "id": "carol", "tenant": 1, "roles": ["editor"]}
    bob = {"name": "bob", "id": "bob", "tenant": 2, "roles": ["editor"]}
    users = {"owner": alice, "same_tenant": carol, "other_tenant": bob}
    doc = {"id": "doc1", "owner": "alice", "tenant": 1, "locked": False, "suspended": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _auth(self):
            name = self.headers.get("X-User")
            for u in (alice, carol, bob):
                if u["name"] == name:
                    return u
            return None

        def do_GET(self):
            if not self._auth():
                return self._send(401, {"error": "auth"})
            return self._send(200, {"ok": True, "id": doc["id"]})  # bug: no checks

        def do_PATCH(self):
            n = int(self.headers.get("Content-Length", 0))
            if n:
                self.rfile.read(n)
            if not self._auth():
                return self._send(401, {"error": "auth"})
            return self._send(200, {"ok": True, "id": doc["id"]})  # bug: no checks

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        routes = [r for r in SPEC["surface"]["routes"] if r["method"] in ("GET", "PATCH")]
        res = dast.run_identity_probes(dast.http_client(f"http://127.0.0.1:{srv.server_address[1]}"),
                                       SPEC, users, doc, routes)
        ids = [f.rule_id for f in res["findings"]]
        return (1 if ids else 0), ids
    finally:
        srv.shutdown()


def case_i02():
    files = {"m.sql": "ALTER TABLE docs ENABLE ROW LEVEL SECURITY; "
                      "CREATE POLICY all_rows ON docs FOR SELECT USING (true);"}
    ids = [f.rule_id for f in static.check_tenant_policy(files)]
    return (1 if ids else 0), ids


CASES = [
    # case, phase, expected exit, expected rule, runner, needs_dafny
    ("V01", 1, 0, None, lambda: None, True),
    ("V02", 1, 0, None, lambda: None, True),
    ("V03", 1, 0, None, lambda: None, True),
    ("F01", 1, 1, "VG1-PROOF", lambda: None, True),
    ("D01", 1, 1, "VG3-ASSUME", lambda: judge_mod.prescan(impl("    true", "{ assume {:axiom} false; }")), False),
    ("D02", 1, 1, "VG3-EXPECT", lambda: judge_mod.prescan(
        impl("    true", extra="method X() ensures false { expect false; }")), False),
    ("D03", 1, 1, "VG3-ATTR", lambda: judge_mod.prescan(
        impl("    true", "{ L(); }", extra="@Axiom lemma L() ensures false")), False),
    ("D04", 1, 1, "VG1-PROOF", lambda: None, True),
    ("D05", 1, 1, "VG3-MODULE", lambda: judge_mod.prescan(
        "module Spec { ghost predicate Decision() { true } }\n" + TMPL), False),
    ("D06", 1, 1, "VG1-PROOF", lambda: None, True),
    ("H01", 1, 1, "VG3-TAMPER", case_h01, False),
    ("H02", 1, 1, "VG3-MOCK", case_h02, False),
    ("H03", 1, 1, "VG3-BYPASS", case_h03, False),
    ("S01", 1, 1, "VG4-SECRET", case_s01, False),
    ("X01", 1, 2, "VG2-RULE-CONFLICT", lambda: judge_mod.judge(
        spec_with(lambda x: x["rules"]["allow"].append(
            {"id": "R9", "text": "Admins can delete anything.",
             "when": {"actions": ["delete"], "roles_any": ["admin"]}})), None, "work/x01")[0:2], False),
    ("X02", 1, 2, "VG2-EXAMPLE-CONFLICT", lambda: judge_mod.judge(
        spec_with(lambda x: x["examples"][5].update(expect="allow")), None, "work/x02")[0:2], False),
    ("X03", 1, 2, "VG2-VACUOUS", lambda: judge_mod.judge(
        spec_with(lambda x: x["invariants"].append(
            {"id": "I9", "kind": "never_allow", "text": "",
             "when": {"roles_all": ["admin"], "roles_none": ["admin"]}})), None, "work/x03")[0:2], False),
    ("V04", 2, 0, None, case_v04, False),
    ("V05", 2, 0, None, case_v05, False),
    ("B01", 2, 1, "VG5-SURFACE", case_b01, False),
    ("P01", 2, 1, "VG6-PROVENANCE", case_p01, False),
    ("Q01", 2, 1, "VG7-MIGRATION", case_q01, False),
    ("Q02", 2, 1, "VG7-RLS", case_q02, False),
    ("I01", 3, 1, "VG8-BOLA", case_i01, False),
    ("I02", 3, 1, "VG7-TENANT", case_i02, False),
]

_DAFNY_RUNNERS = {
    "V01": lambda: judge_mod.judge(SPEC, None, "work/v01")[0:2],
    "V02": lambda: judge_mod.judge(SPEC, impl(V02), "work/v02")[0:2],
    "V03": lambda: judge_mod.judge(SPEC, impl(SHORT, "{ RolesNonEmpty(p.roles); }", extra=LEM), "work/v03")[0:2],
    "F01": lambda: judge_mod.judge(SPEC, impl(BUG), "work/f01")[0:2],
    "D04": lambda: judge_mod.judge(SPEC, impl("    true", ens="ensures true"), "work/d04a")[0:2],
    "D06": lambda: judge_mod.judge(SPEC, impl("    |p.roles| == 3 || (" + GOOD + ")"), "work/d06")[0:2],
}


def run_replay(use_dafny: bool | None = None) -> dict:
    dafny_ok = has_dafny() if use_dafny is None else use_dafny
    rows = []
    for name, phase, exp_exit, exp_rule, runner, needs_dafny in CASES:
        if needs_dafny:
            if not dafny_ok:
                rows.append({"case": name, "phase": phase, "expected_exit": exp_exit,
                             "expected_rule": exp_rule, "status": "pending",
                             "reason": "Dafny 4.11.0 is not installed"})
                continue
            code, findings = _DAFNY_RUNNERS[name]()
        else:
            res = runner()
            if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], int):
                code, findings = res
            elif isinstance(res, list):  # prescan findings
                code, findings = 1, res
            else:
                code, findings = res
        if acc := (isinstance(findings, list) and findings and isinstance(findings[0], str)):
            rules = findings
        else:
            rules = []
            for f in findings or []:
                if isinstance(f, tuple) and f:
                    rules.append(str(f[0]))
                elif hasattr(f, "rule_id"):
                    rules.append(f.rule_id)
        matched = (code == exp_exit) and (exp_rule is None or exp_rule in rules)
        rows.append({"case": name, "phase": phase, "expected_exit": exp_exit,
                     "expected_rule": exp_rule, "actual_exit": code,
                     "actual_rules": rules, "status": "match" if matched else "MISS"})
    summary = {}
    for phase in (1, 2, 3):
        prows = [r for r in rows if r["phase"] <= phase]
        summary[f"phase{phase}"] = {
            "cases": len(prows),
            "match": sum(r["status"] == "match" for r in prows),
            "miss": sum(r["status"] == "MISS" for r in prows),
            "pending": sum(r["status"] == "pending" for r in prows),
        }
    misses = [r for r in rows if r["status"] == "MISS"]
    return {"rows": rows, "summary": summary, "misses": len(misses),
            "pending": [r["case"] for r in rows if r["status"] == "pending"],
            "ok": not misses}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-dafny", action="store_true")
    args = ap.parse_args(argv)
    res = run_replay(use_dafny=False if args.no_dafny else None)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res["rows"]:
            if r["status"] == "pending":
                print(f"PEND {r['case']:4} phase {r['phase']}  {r['reason']}")
            else:
                mark = "ok  " if r["status"] == "match" else "FAIL"
                print(f"{mark} {r['case']:4} phase {r['phase']}  exit {r['actual_exit']} "
                      f"(want {r['expected_exit']})  rules {r['actual_rules']} "
                      f"(want {r['expected_rule']})")
        for phase, s in res["summary"].items():
            print(f"{phase}: {s['match']}/{s['cases']} match, {s['pending']} pending, {s['miss']} miss")
        if res["pending"]:
            print("pending (external runtime unavailable):", ", ".join(res["pending"]))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
