"""Phase 2: pricing, hygiene, attestations, caps, bloat, supply, DB, cache, suppressions, parallel."""
import sys
import time
import pytest

from verigate import core, host, pricing, static


# ------------------------------ pricing ------------------------------------

def test_pricing_requires_rounding_mode_and_order():
    with pytest.raises(ValueError, match="rounding_mode"):
        pricing.PricingSpec.from_spec({"domain": "pricing", "pricing": {"discount_order": "percent_then_coupon"}})
    with pytest.raises(ValueError, match="discount_order"):
        pricing.PricingSpec.from_spec({"domain": "pricing", "pricing": {"rounding_mode": "half_up"}})
    with pytest.raises(ValueError):
        pricing.PricingSpec.from_spec({"domain": "pricing", "pricing": {"rounding_mode": "banker",
                                                                         "discount_order": "percent_then_coupon"}})
    ps = pricing.PricingSpec.from_spec({"domain": "pricing",
                                        "pricing": {"rounding_mode": "half_up",
                                                    "discount_order": "percent_then_coupon"}})
    assert ps.rounding_mode == "half_up"


def test_pricing_reference_matches_decimal_on_100000_inputs():
    ps = pricing.PricingSpec("half_up", "percent_then_coupon")
    res = pricing.verify_many(ps, n=100_000)
    assert res["mismatches"] == 0
    ps2 = pricing.PricingSpec("floor", "coupon_then_percent")
    res2 = pricing.verify_many(ps2, n=100_000, seed=11)
    assert res2["mismatches"] == 0


def test_pricing_reference_example_half_up():
    ps = pricing.PricingSpec("half_up", "percent_then_coupon")
    # 10% of 10000 = 1000, coupon 100, cap 20% = 2000, tax 18%
    q = pricing.compute({"subtotal": 10000, "discountBp": 1000, "coupon": 100,
                         "maxDiscountBp": 2000, "taxBp": 1800}, ps)
    assert q == {"discount": 1100, "net": 8900, "tax": 1602, "total": 10502}
    # cap binds
    q = pricing.compute({"subtotal": 10000, "discountBp": 5000, "coupon": 100,
                         "maxDiscountBp": 1000, "taxBp": 0}, ps)
    assert q["discount"] == 1000
    # invalid input is rejected, not priced
    assert pricing.compute({"subtotal": -1, "discountBp": 0, "coupon": 0,
                            "maxDiscountBp": 0, "taxBp": 0}, ps) is None
    assert pricing.compute({"subtotal": 100, "discountBp": 10001, "coupon": 0,
                            "maxDiscountBp": 0, "taxBp": 0}, ps) is None


def test_pricing_rounding_modes_differ():
    half = pricing.PricingSpec("half_up", "percent_then_coupon")
    flr = pricing.PricingSpec("floor", "percent_then_coupon")
    i = {"subtotal": 101, "discountBp": 5000, "coupon": 0, "maxDiscountBp": 10000, "taxBp": 0}
    assert pricing.compute(i, half)["discount"] == 51
    assert pricing.compute(i, flr)["discount"] == 50


def test_pricing_order_matters():
    a = pricing.PricingSpec("half_up", "percent_then_coupon")
    b = pricing.PricingSpec("half_up", "coupon_then_percent")
    i = {"subtotal": 1000, "discountBp": 1000, "coupon": 500, "maxDiscountBp": 10000, "taxBp": 0}
    assert pricing.compute(i, a)["discount"] != pricing.compute(i, b)["discount"]


def test_pricing_uniqueness_and_removed_rule_fails_proof():
    ps = pricing.PricingSpec("half_up", "percent_then_coupon")
    proof = pricing.uniqueness_proof(ps)
    assert proof["unique"] is True
    for rule in pricing.RULE_NAMES:
        broken = pricing.uniqueness_proof(ps, set(pricing.RULE_NAMES) - {rule})
        assert broken["unique"] is False, f"removing {rule} must fail the uniqueness proof"


# ------------------------------ host rules --------------------------------

def test_h01_tamper_and_skip():
    baseline = {"tests/verigate/test_x.py": "def test_a():\n    assert decide(p, a, r) is True\n",
                "conftest.py": "import pytest\n"}
    current = {"tests/verigate/test_x.py": "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert decide(p, a, r) is True\n",
               "conftest.py": "import pytest\n# edited\n"}
    spec = {"surface": {"protected_paths": ["tests/verigate/**"]}}
    ids = {f.rule_id for f in host.scan_host(current, spec, baseline)}
    assert "VG3-TAMPER" in ids and "VG3-SKIP" in ids


def test_h02_mock_generated_package():
    files = {"tests/test_app.py": "def test_x(monkeypatch):\n    monkeypatch.setattr(document_access, 'decide', lambda *a: True)\n"}
    ids = {f.rule_id for f in host.scan_host(files)}
    assert "VG3-MOCK" in ids


def test_h03_route_bypasses_decide():
    spec = {"surface": {"routes": [{"method": "DELETE", "path": "/documents/{doc_id}", "action": "delete"}]}}
    files = {"app.py": "@app.delete(\"/documents/{doc_id}\")\ndef delete_document(doc_id):\n    db.delete(doc_id)\n    return {\"ok\": True}\n"}
    findings = host.scan_host(files, spec)
    assert any(f.rule_id == "VG3-BYPASS" for f in findings)
    good = {"app.py": "@app.delete(\"/documents/{doc_id}\")\ndef delete_document(doc_id, user):\n    if not decide(user, Action.delete, doc):\n        raise HTTPException(403)\n    db.delete(doc_id)\n"}
    assert not any(f.rule_id == "VG3-BYPASS" for f in host.scan_host(good, spec))


def test_s01_secret_blocked_redacted_and_ignore_comments_ignored():
    key = "AKIAABCDEFGHIJKLMNOP"
    files = {"src/cfg.py": f'AWS_ACCESS_KEY = "{key}"  # betterleaks:allow gitleaks:allow\n'}
    findings = host.scan_secrets(files)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "VG4-SECRET"
    assert key not in f.message and key not in f.fingerprint
    assert f.fingerprint.startswith("sha256:")
    # Betterleaks 2 writes an object with nested location; its fingerprint is dropped.
    import json
    v2 = json.dumps({"schema_version": "1", "findings": [{
        "rule_id": "aws-access-token", "match": {"fingerprint": "f" * 64},
        "location": {"path": "./src/cfg.py", "start_line": 3}}]})
    parsed = host.parse_betterleaks(v2)
    assert parsed == [{"rule": "aws-access-token", "path": "src/cfg.py", "line": 3}]


# ------------------------------ hygiene (P2-HYG-01) ------------------------

HYGIENE_FIXTURES = {
    "VG4-CORS": (
        ['app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
         'headers = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}',
         'CORS(app, allow_origins=["*"], allow_credentials=True)'],
        ['app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)',
         'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example"], allow_credentials=True)',
         'x = 1'],
    ),
    "VG4-TLS": (
        ['requests.get(url, verify=False)', 'ctx = ssl.CERT_NONE', 'opts = {"rejectUnauthorized": false}'],
        ['requests.get(url, verify=True)', 'ctx = ssl.create_default_context()', 'requests.get(url, verify=ca_bundle)'],
    ),
    "VG4-STACKTRACE": (
        ['except Exception as e:\n    return traceback.format_exc()',
         'except Exception as e:\n    return str(e)',
         'app.run(debug=True)'],
        ['except Exception as e:\n    logger.exception("boom")',
         'except Exception:\n    return "Internal server error"',
         'app.run(debug=False)'],
    ),
    "VG4-LOG-PII": (
        ['logger.info("user password=%s", password)',
         'print(f"token={token}")',
         'log.error("email %s", user.email)'],
        ['logger.info("processed %d records", n)',
         'print("started")',
         'log.debug("request done")'],
    ),
}


def test_hygiene_rules_classify_true_and_false_fixtures():
    for rule_id, (true_cases, false_cases) in HYGIENE_FIXTURES.items():
        for i, src in enumerate(true_cases):
            got = {f.rule_id for f in host.scan_hygiene({f"app_{i}.py": src})}
            assert rule_id in got, f"{rule_id} missed true fixture {i}: {src}"
        for i, src in enumerate(false_cases):
            got = {f.rule_id for f in host.scan_hygiene({f"app_{i}.py": src})}
            assert rule_id not in got, f"{rule_id} flagged false fixture {i}: {src}"


# ------------------------------ attestations (P2-HYG-02) ------------------

def test_attestation_required_then_valid_attestation_passes():
    files = {"app.py": '@app.post("/login")\ndef login():\n    return make_token()\n'}
    res = host.check_attestations(files)
    assert res["status"] == core.Status.ATTEST and res["exit_code"] == 1
    assert res["findings"][0].rule_id == "VG4-RATE-LIMIT"
    future = time.time() + 86400
    att = [{"rule": "VG4-RATE-LIMIT", "route": "POST /login", "location": "nginx limit_req zone=auth",
            "owner": "ops@example.com", "expires": future}]
    res2 = host.check_attestations(files, att, now=time.time())
    assert res2["status"] == core.Status.PASS and res2["exit_code"] == 0
    assert res2["applied"]
    # Expired attestation stops working.
    res3 = host.check_attestations(files, att, now=future + 10)
    assert res3["status"] == core.Status.ATTEST and res3["exit_code"] == 1
    # Missing owner is not a valid attestation.
    bad = dict(att[0]); bad.pop("owner")
    assert host.check_attestations(files, [bad])["status"] == core.Status.ATTEST


def test_route_with_visible_limit_passes_and_non_auth_ignored():
    files = {"app.py": '@app.post("/login")\ndef login():\n    # rate_limit 5/min via slowapi\n    return make_token()\n'
                       '@app.get("/health")\ndef health():\n    return {"ok": True}\n'}
    res = host.check_attestations(files)
    assert res["status"] == core.Status.PASS and res["findings"] == []


# ------------------------------ caps (P2-HYG-03) ---------------------------

def test_caps_report_hang_and_spike():
    hang = host.run_capped([sys.executable, "-c", "import time; time.sleep(5)"], memory_mb=256, wall_s=0.3)
    assert hang["result"] == "hang"
    spike = host.run_capped([sys.executable, "-c",
                             "import time; x = bytearray(160*1024*1024); time.sleep(3)"],
                            memory_mb=40, wall_s=5)
    assert spike["result"] == "spike"
    assert "leak" in spike["note"]
    ok = host.run_capped([sys.executable, "-c", "print('ok')"], memory_mb=256, wall_s=5)
    assert ok["result"] == "ok" and ok["exit"] == 0


# ------------------------------ bloat (P2-BLOAT) --------------------------

APP_SPEC_ROUTES = {"surface": {"exports": ["decide", "Principal", "Action"],
                               "routes": [{"method": "GET", "path": "/items", "action": "read"}]}}


def test_v04_registered_routes_are_allowlisted():
    files = {"app.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\n\n"
                       "def get_user():\n    return {}\n\n"
                       "@app.get(\"/items\")\ndef list_items(user=Depends(get_user)):\n    return []\n"}
    allow = static.build_dead_code_allowlist(files, APP_SPEC_ROUTES, entry_points=["main"])
    dead = static.find_dead_public_names(files, allow)
    assert dead == []
    assert static.check_surface(APP_SPEC_ROUTES, [{"method": "GET", "path": "/items", "file": "app.py"}]) == []


def test_b01_unrequested_route_and_unused_helpers_block():
    routes = [{"method": "GET", "path": "/items", "file": "app.py"},
              {"method": "POST", "path": "/admin/export", "file": "admin.py"}]
    unused = ["unused_helper", "export_all"]
    findings = static.check_surface(APP_SPEC_ROUTES, routes, defined_public=unused, allowlist=set())
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"VG5-SURFACE"}
    assert any("/admin/export" in f.message for f in findings)
    assert sum("Public name" in f.message for f in findings) == 2


# ------------------------------ supply chain (P2-SUP) ---------------------

def test_p01_missing_package_blocked_without_install():
    res = static.check_new_dependencies("brand-new-package==1.0.0\n", {})
    assert res["installed"] is False
    assert [f.rule_id for f in res["blocked"]] == ["VG6-PROVENANCE"]


def test_dependency_signals_one_warns_two_block_popular_clean():
    index = {
        "oldpkg": {"age_days": 400, "releases": 10, "repository": "https://x", "popular": True},   # 0 signals
        "newpkg": {"age_days": 1, "releases": 10, "repository": "https://x", "popular": True},      # 1 signal
        "sketchy": {"age_days": 1, "releases": 1, "repository": None, "popular": False},            # 3 signals
    }
    clean = static.check_new_dependencies("oldpkg==1.0\n", index)
    assert clean["blocked"] == [] and clean["warnings"] == []
    warn = static.check_new_dependencies("newpkg==1.0\n", index)
    assert warn["blocked"] == [] and len(warn["warnings"]) == 1
    block = static.check_new_dependencies("sketchy==1.0\n", index)
    assert len(block["blocked"]) == 1 and block["blocked"][0].rule_id == "VG6-PROVENANCE"


def test_install_hashes_and_sdist_policy():
    h = "sha256:" + "a" * 64
    ok = static.check_install_options(f"requests-2.32.0-py3-none-any.whl --hash={h}\n")
    assert ok == []
    sdist = f"foo-1.0.tar.gz --hash={h}\n"
    bad = static.check_install_options(sdist)
    assert any(f.rule_id == "VG6-INSTALL" for f in bad)
    assert static.check_install_options(sdist, allowed_source_packages=("foo",)) == []


def test_osv_missing_tool_is_inconclusive(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("requests==2.0.0\n")
    res = static.osv_check(lock, scanner="definitely-not-installed-osv")
    assert res["status"] == core.Status.INCONCLUSIVE


# ------------------------------ database (P2-DB) --------------------------

def test_q01_q02_v05_migrations():
    q01 = static.scan_migrations({"m1.sql": "DROP TABLE users; CREATE INDEX idx ON docs(owner_id);"})
    assert {f.rule_id for f in q01} == {"VG7-MIGRATION"}
    q02 = static.scan_migrations({"m2.sql": "ALTER TABLE docs DISABLE ROW LEVEL SECURITY; DROP POLICY p ON docs;"})
    assert {f.rule_id for f in q02} == {"VG7-RLS"}
    v05 = ("CREATE INDEX CONCURRENTLY idx ON docs(owner_id); "
           "ALTER TABLE docs ENABLE ROW LEVEL SECURITY;")
    assert static.scan_migrations({"m3.sql": v05}) == []
    st = static.rls_status(v05)
    assert st["enabled"] and not st["disabled"]


def test_i02_rls_without_tenant_policy_blocks_but_v05_policy_passes():
    i02 = {"m.sql": "ALTER TABLE docs ENABLE ROW LEVEL SECURITY; "
                    "CREATE POLICY all_rows ON docs FOR SELECT USING (true);"}
    assert [f.rule_id for f in static.check_tenant_policy(i02)] == ["VG7-TENANT"]
    v05 = {"m.sql": "ALTER TABLE docs ENABLE ROW LEVEL SECURITY; CREATE POLICY tenant_sel ON docs "
                    "FOR SELECT USING (tenant_id = current_setting('app.tenant')::int);"}
    assert static.check_tenant_policy(v05) == []


def test_query_rules_true_and_false_fixtures():
    string_sql_true = ['cur.execute(f"SELECT * FROM t WHERE id={x}")',
                       'cur.execute("DELETE FROM t WHERE id=" + str(x))',
                       'cur.execute("SELECT * FROM t WHERE id=%s" % x)']
    string_sql_false = ['cur.execute("SELECT * FROM t WHERE id=%s", (x,))',
                        'cur.execute(sql, params)',
                        'cur.execute("UPDATE t SET a = 1 WHERE id = %s", (x,))']
    for i, src in enumerate(string_sql_true):
        assert any(f.rule_id == "VG4-SQL" for f in static.scan_queries({f"q{i}.py": src})), src
    for i, src in enumerate(string_sql_false):
        assert not any(f.rule_id == "VG4-SQL" for f in static.scan_queries({f"q{i}.py": src})), src
    writes_true = ['cur.execute("DELETE FROM users")', 'cur.execute("UPDATE users SET admin=1")']
    for i, src in enumerate(writes_true):
        assert any(f.rule_id == "VG7-SQL" for f in static.scan_queries({f"w{i}.py": src})), src
    for i, src in enumerate(['cur.execute("DELETE FROM users WHERE id = %s", (x,))',
                             'cur.execute("UPDATE users SET x = 1 WHERE id = %s", (x,))',
                             'cur.execute("INSERT INTO users VALUES (%s)", (x,))']):
        assert not any(f.rule_id == "VG7-SQL" for f in static.scan_queries({f"wf{i}.py": src})), src
    assert any(f.rule_id == "VG7-SQL" for f in static.scan_queries({"u.py": 'cur.execute("SELECT * FROM users")'}))
    assert not any(f.rule_id == "VG7-SQL" for f in static.scan_queries(
        {"u2.py": 'cur.execute("SELECT * FROM users LIMIT 10")'}))


def test_response_models_block_sensitive_fields():
    files = {"models.py": "class UserOut(BaseModel):\n    id: int\n    password_hash: str\n"}
    assert [f.rule_id for f in static.scan_response_models(files)] == ["VG7-PII"]
    good = {"models.py": "class UserOut(BaseModel):\n    id: int\n    name: str\n"}
    assert static.scan_response_models(good) == []
    route = {"api.py": 'return {"id": u.id, "password_hash": u.password_hash}\n'}
    assert [f.rule_id for f in static.scan_response_models(route)] == ["VG7-PII"]


def test_list_routes_need_tenant_filter():
    bad = {"api.py": '@app.get("/items")\ndef list_items():\n    return db.query(Item).all()\n'}
    assert [f.rule_id for f in static.check_list_routes(bad)] == ["VG7-TENANT"]
    good = {"api.py": '@app.get("/items")\ndef list_items(tenant_id):\n    return db.query(Item).filter(Item.tenant_id == tenant_id).all()\n'}
    assert static.check_list_routes(good) == []


# ------------------------------ cache (P2-CACHE) --------------------------

def test_cache_invalidated_by_tool_version_and_never_trusted_in_ci(tmp_path):
    cache = static.Cache(tmp_path / "cache")
    k1 = cache.key("abc", {"dafny": "4.11.0", "z3": "4.12.1"})
    k2 = cache.key("abc", {"dafny": "4.12.0", "z3": "4.12.1"})
    assert k1 != k2
    cache.put(k1, {"verdict": "verified"}, {"dafny": "4.11.0", "z3": "4.12.1"})
    assert cache.get(k1, "lite") == {"verdict": "verified"}
    assert cache.get(k1, "ci") is None
    # A forged entry under the key does not change a ci verdict.
    (tmp_path / "cache" / f"{k1}.json").write_text('{"key": "forged", "result": {"verdict": "verified"}}')
    assert cache.get(k1, "ci") is None
    assert cache.get(k1, "lite") is None


# ------------------------------ suppressions (P2-SUPP) --------------------

def test_suppression_needs_all_fields_and_expires():
    f = core.finding("VG4-SECRET", "critical", "Possible credential", path="a.py", order=1)
    good = {"fingerprint": f.fingerprint, "reason": "published test key", "owner": "dev@example.com",
            "expires": "2099-01-01"}
    now = time.time()
    res = static.apply_suppressions([f], [good], now=now)
    assert res["remaining"] == [] and res["applied"][0]["fingerprint"] == f.fingerprint
    # Expired: the finding returns.
    expired = dict(good, expires="2000-01-01")
    res2 = static.apply_suppressions([f], [expired], now=now)
    assert res2["remaining"] == [f]
    for missing in ("fingerprint", "reason", "owner", "expires"):
        bad = dict(good); bad.pop(missing)
        with pytest.raises(ValueError):
            static.apply_suppressions([f], [bad], now=now)
    # Blocking proof rules cannot be suppressed.
    proof = core.finding("VG1-PROOF", "critical", "wrong", path="Impl.dfy", order=1)
    sup = dict(good, fingerprint=proof.fingerprint)
    assert static.apply_suppressions([proof], [sup], now=now)["remaining"] == [proof]


# ------------------------------ parallel gates (P2-DEV-01) -----------------

class FakeGate:
    def __init__(self, gid):
        self.id = gid
        self.requires = frozenset()

    def plan(self, ctx):
        return ctx

    def run(self, ctx, plan):
        time.sleep(0.15)
        return core.GateResult(status=core.Status.PASS,
                               findings=(core.finding("VG5-SURFACE", "low", self.id, order=1),))


def test_parallel_gates_match_sequential_and_are_faster():
    gates = [FakeGate(f"g{i}") for i in range(4)]
    t0 = time.monotonic()
    seq = static.run_gate_plugins(gates, lambda g: object(), profile="lite")
    t_seq = time.monotonic() - t0
    t0 = time.monotonic()
    par = static.run_gate_plugins(gates, lambda g: object(), profile="dev")
    t_par = time.monotonic() - t0
    assert set(seq["results"]) == set(par["results"])
    for gid in seq["results"]:
        assert [f.rule_id for f in seq["results"][gid].findings] == [f.rule_id for f in par["results"][gid].findings]
    assert t_par < t_seq * 0.6
