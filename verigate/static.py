"""Phase 2 static gates: bloat, supply chain, database, cache, suppressions."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import core


def _files(files: dict[str, str]) -> dict[str, str]:
    return {p.replace("\\", "/"): c for p, c in files.items()}


# ====================== bloat (P2-BLOAT-01, P2-BLOAT-02) ======================

_TOP_PACKAGES = {
    "requests", "flask", "django", "fastapi", "numpy", "pandas", "pytest", "pydantic",
    "sqlalchemy", "uvicorn", "click", "pyyaml", "jinja2", "boto3", "celery", "redis",
    "httpx", "aiohttp", "starlette", "werkzeug", "cryptography", "pillow", "scipy",
}


def build_dead_code_allowlist(files: dict[str, str], spec: dict | None = None,
                              dependencies=(), entry_points=()) -> set[str]:
    """P2-BLOAT-02: allowlist from registered routes, dependencies and entry points."""
    files = _files(files)
    allow = set(entry_points)
    if spec:
        allow.update(spec.get("surface", {}).get("exports", []))
    allow.update(dependencies)
    text = "\n".join(files.values())
    # Registered route handlers: @app.get(...) def name
    for m in re.finditer(r"@\w+\.(?:get|post|put|patch|delete|route|websocket)\([^\n]*\)\s*\n"
                         r"\s*(?:async\s+)?def\s+(\w+)", text):
        allow.add(m.group(1))
    # Registered via app.add_api_route / include_router with handler names.
    for m in re.finditer(r"(?:add_api_route|include_router)\([^)]*?([A-Za-z_]\w*)", text):
        allow.add(m.group(1))
    # Dependency injection and framework hooks.
    for m in re.finditer(r"Depends\(\s*([A-Za-z_]\w*)", text):
        allow.add(m.group(1))
    # Names referenced anywhere (calls, decorators, __all__).
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", text):
        allow.add(m.group(1))
    for m in re.finditer(r"__all__\s*=\s*\[([^\]]*)\]", text):
        allow.update(re.findall(r"['\"](\w+)['\"]", m.group(1)))
    return allow


def find_dead_public_names(files: dict[str, str], allowlist: set[str]) -> list[dict]:
    """Module-level defs that nothing references and the allowlist does not cover."""
    files = _files(files)
    defs = {}
    for path, text in files.items():
        for m in re.finditer(r"^def\s+([A-Za-z]\w*)\s*\(", text, re.M):
            defs.setdefault(m.group(1), (path, text.count("\n", 0, m.start()) + 1))
    all_text = "\n".join(files.values())
    dead = []
    for name, (path, line) in sorted(defs.items()):
        if name.startswith("_") or name in allowlist:
            continue
        uses = len(re.findall(r"\b" + re.escape(name) + r"\b", all_text))
        if uses <= 1:  # only its own definition
            dead.append({"name": name, "path": path, "line": line})
    return dead


def check_surface(spec: dict, code_routes: list[dict], defined_public: list[str] | None = None,
                  allowlist: set[str] | None = None) -> list[core.Finding]:
    """P2-BLOAT-01: compare routes and public names with the spec (VG5-SURFACE).

    B01: an unrequested /admin/export route and two unused helpers block.
    """
    declared = {(r["method"].upper(), r["path"]) for r in spec.get("surface", {}).get("routes", [])}
    actual = {(r["method"].upper(), r["path"]) for r in code_routes}
    out = []
    order = 0
    for method, path in sorted(actual - declared):
        order += 1
        out.append(core.finding("VG5-SURFACE", "high",
                                f"Route {method} {path} is not declared in the spec",
                                path=r_route_path(code_routes, method, path), order=order))
    exports = set(spec.get("surface", {}).get("exports", []))
    allow = set(allowlist or ())
    for name in sorted(set(defined_public or []) - exports - allow):
        order += 1
        out.append(core.finding("VG5-SURFACE", "medium",
                                f"Public name {name} is not declared in the spec", order=order))
    return out


def r_route_path(routes, method, path):
    for r in routes:
        if r["method"].upper() == method and r["path"] == path:
            return r.get("file") or r.get("path_file")
    return None


# ====================== supply chain (P2-SUP-01..04) ======================

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _lookalike(name: str) -> str | None:
    """A name close to a top-5000 package (edit distance 1 or 2 on a prefix)."""
    if name in _TOP_PACKAGES:
        return None
    for top in _TOP_PACKAGES:
        if abs(len(top) - len(name)) <= 2 and _levenshtein(name, top) <= 2:
            return top
    return None


def _dist_name(line: str) -> str:
    token = re.split(r"[=<>!~;\[]", line.split()[0], 1)[0]
    m = re.match(r"^([A-Za-z0-9_.]+?)(?:-\d|\.whl|\.tar\.gz|\.zip|\.tgz|$)", token)
    return (m.group(1) if m else token).lower()


def parse_requirements(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        out.append(_dist_name(line))
    return [n for n in out if n]


def check_new_dependencies(requirements: str, index: dict, policy: dict | None = None,
                           now: float | None = None) -> dict:
    """P2-SUP-02 and P2-SUP-03: check new dependencies before install.

    ``index`` maps a package name to facts: age_days, releases, repository
    and popular. One signal warns, two block, a missing package always
    blocks. No install is attempted here.
    """
    policy = policy or {}
    now = time.time() if now is None else now
    min_age = int(policy.get("min_age_days", 30))
    warnings, blocked = [], []
    order = 0
    for name in parse_requirements(requirements):
        facts = index.get(name)
        if facts is None:
            order += 1
            blocked.append(core.finding("VG6-PROVENANCE", "critical",
                                        f"Package {name} is not in the index; install refused",
                                        path="requirements.txt", order=order))
            continue
        signals = []
        if facts.get("age_days", 10**9) < min_age:
            signals.append(f"published {facts.get('age_days', 0)} days ago (< {min_age})")
        if facts.get("releases", 10**9) <= 2:
            signals.append(f"only {facts.get('releases')} release(s)")
        if not facts.get("repository"):
            signals.append("no repository")
        if not facts.get("popular"):
            near = facts.get("lookalike") or _lookalike(name)
            if near:
                signals.append(f"name close to top package {near}")
        if len(signals) >= 2:
            order += 1
            blocked.append(core.finding("VG6-PROVENANCE", "high",
                                        f"Package {name} has {len(signals)} risk signals: " + "; ".join(signals),
                                        path="requirements.txt", order=order))
        elif signals:
            warnings.append({"package": name, "signals": signals})
    return {"blocked": blocked, "warnings": warnings,
            "installed": False, "action": "do not install"}  # never call pip


_HASH_LINE = re.compile(r"--hash=sha256:[0-9a-f]{64}")
_SDIST = re.compile(r"(\.tar\.gz|\.zip|\.tgz)(\s|$|#)", re.I)


def check_install_options(requirements: str, allowed_source_packages=()) -> list[core.Finding]:
    """P2-SUP-04: installs use hashes and wheels only; an sdist needs an exception."""
    out = []
    order = 0
    for raw in requirements.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name = _dist_name(line)
        is_wheel = ".whl" in line.lower()
        is_sdist = bool(_SDIST.search(line))
        has_hash = bool(_HASH_LINE.search(raw))
        if is_sdist and name not in allowed_source_packages:
            order += 1
            out.append(core.finding("VG6-INSTALL", "high",
                                    f"{name} uses a source distribution without a policy exception",
                                    path="requirements.txt", order=order))
        elif not is_wheel and not is_sdist and not has_hash:
            order += 1
            out.append(core.finding("VG6-INSTALL", "medium",
                                    f"{name} has no hash pin",
                                    path="requirements.txt", order=order))
    return out


def parse_osv_report(report: str) -> list[dict]:
    try:
        data = json.loads(report)
    except ValueError as exc:
        raise core.SchemaError("unreadable OSV report") from exc
    out = []
    for res in data.get("results", []):
        for pkg in res.get("packages", []):
            for vuln in pkg.get("vulnerabilities", []):
                out.append({"id": vuln.get("id"), "summary": vuln.get("summary", ""),
                            "package": (pkg.get("package") or {}).get("name")})
    return out


def osv_check(lockfile: str | Path, *, offline_db: str = "", scanner: str = "osv-scanner",
              timeout_s: int = 60) -> dict:
    """P2-SUP-01: OSV-Scanner online/offline. A missing tool is inconclusive."""
    exe = shutil.which(scanner)
    if not exe:
        return {"status": core.Status.INCONCLUSIVE, "findings": [],
                "reason": "osv-scanner not found", "tool": scanner}
    args = [exe, "--format", "json", "--lockfile", str(lockfile)]
    if offline_db:
        args += ["--offline", "--database", offline_db]
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return {"status": core.Status.INCONCLUSIVE, "findings": [], "reason": "timeout"}
    try:
        vulns = parse_osv_report(p.stdout)
    except core.SchemaError:
        return {"status": core.Status.INCONCLUSIVE, "findings": [], "reason": "unreadable report"}
    findings = [core.finding("VG6-OSV", "high", f"Known vulnerability {v['id']} in {v['package']}",
                             path=str(lockfile), order=i + 1) for i, v in enumerate(vulns)]
    return {"status": core.Status.FAIL if findings else core.Status.PASS, "findings": findings}


# ====================== database static (P2-DB-01..05) ======================

def _statements(sql: str) -> list[str]:
    sql = re.sub(r"--[^\n]*", "", sql)
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.S)
    return [s.strip() for s in sql.split(";") if s.strip()]


def scan_migrations(sql_files: dict[str, str]) -> list[core.Finding]:
    """P2-DB-01 and P2-DB-02.

    Blocks DROP TABLE and a non-concurrent index (VG7-MIGRATION); blocks
    disabling row security and dropping a policy (VG7-RLS). Enabling row
    security passes. The direction comes from the parsed statement.
    """
    out = []
    order = 0
    for path, text in _files(sql_files).items():
        for stmt in _statements(text):
            up = re.sub(r"\s+", " ", stmt).strip()
            if re.search(r"\bDROP\s+TABLE\b", up, re.I):
                order += 1
                out.append(core.finding("VG7-MIGRATION", "critical", "DROP TABLE in migration", path=path, order=order))
            if re.search(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", up, re.I) and not re.search(r"\bCONCURRENTLY\b", up, re.I):
                order += 1
                out.append(core.finding("VG7-MIGRATION", "high",
                                        "CREATE INDEX is not concurrent", path=path, order=order))
            if re.search(r"\bALTER\s+TABLE\s+\S+\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY\b", up, re.I):
                order += 1
                out.append(core.finding("VG7-RLS", "critical", "Row level security disabled", path=path, order=order))
            if re.search(r"\bDROP\s+POLICY\b", up, re.I):
                order += 1
                out.append(core.finding("VG7-RLS", "critical", "Row security policy dropped", path=path, order=order))
    return out


def rls_status(sql: str) -> dict:
    """Direction-aware row security state from the parsed statements."""
    enabled = disabled = False
    policies: list[dict] = []
    for stmt in _statements(sql):
        up = re.sub(r"\s+", " ", stmt).strip()
        if re.search(r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b", up, re.I):
            enabled = True
            disabled = False
        if re.search(r"\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b", up, re.I):
            disabled = True
            enabled = False
        m = re.search(r"\bCREATE\s+POLICY\s+(\S+)\s+ON\s+(\S+)(.*)", up, re.I)
        if m:
            rest = m.group(3)
            tenant = bool(re.search(r"tenant_id\s*=\s*current_setting|tenant_id\s*=\s*\w+", rest, re.I))
            cmd = "ALL"
            cm = re.search(r"\bFOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b", rest, re.I)
            if cm:
                cmd = cm.group(1).upper()
            policies.append({"name": m.group(1), "table": m.group(2), "tenant": tenant, "cmd": cmd,
                             "has_using": "USING" in rest.upper()})
    return {"enabled": enabled, "disabled": disabled, "policies": policies}


def check_tenant_policy(sql_files: dict[str, str]) -> list[core.Finding]:
    """P2-DB-05 / I02: row security on but no tenant policy for SELECT."""
    text = "\n;\n".join(_files(sql_files).values())
    st = rls_status(text)
    if st["disabled"] or not st["enabled"]:
        return []
    tenant_select = [p for p in st["policies"] if p["tenant"] and p["cmd"] in ("SELECT", "ALL") and p["has_using"]]
    if tenant_select:
        return []
    return [core.finding("VG7-TENANT", "critical",
                         "Row security is enabled but no tenant policy exists for SELECT",
                         path=next(iter(_files(sql_files))), order=1)]


_SQL_STRING = re.compile(r"""(?:execute|executemany|raw)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:\+|%|\.format\())""", re.I)
_UNBOUNDED = re.compile(r"""\bSELECT\b[^;"']*\bFROM\b[^;"']*(?!\bLIMIT\b)[;"']?[^\n]*$""", re.I)
_WRITE_NO_WHERE = re.compile(r"\b(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b(?![^;]*\bWHERE\b)[^;]*", re.I)


def scan_queries(files: dict[str, str]) -> list[core.Finding]:
    """P2-DB-03: string-built SQL (VG4-SQL), DELETE/UPDATE without WHERE and
    unbounded reads (VG7-SQL)."""
    files = _files(files)
    out = []
    order = 0
    for path, text in files.items():
        for m in _SQL_STRING.finditer(text):
            order += 1
            out.append(core.finding("VG4-SQL", "critical", "SQL is built with string formatting",
                                    path=path, line=text.count("\n", 0, m.start()) + 1, order=order))
            # Look at the SQL literal inside the call.
        for m in re.finditer(r"""execute\s*\(\s*(?:\w+\.execute\s*\()?(?P<q>["'])(?P<sql>(?:\\.|(?!(?P=q)).)*)(?P=q)""",
                              text, re.S | re.I):
            sql = m.group("sql")
            line = text.count("\n", 0, m.start()) + 1
            if _WRITE_NO_WHERE.search(sql):
                order += 1
                out.append(core.finding("VG7-SQL", "critical", "DELETE or UPDATE without WHERE",
                                        path=path, line=line, order=order))
            if re.search(r"^\s*SELECT\b", sql, re.I) and not re.search(r"\bLIMIT\b", sql, re.I) and "*" in sql:
                order += 1
                out.append(core.finding("VG7-SQL", "high", "Unbounded SELECT (no LIMIT)",
                                        path=path, line=line, order=order))
    return out


_SENSITIVE_FIELDS = ("password_hash", "password", "secret", "token", "ssn", "credit_card", "api_key")


def scan_response_models(files: dict[str, str]) -> list[core.Finding]:
    """P2-DB-04: response models must not expose password_hash, tokens or PII."""
    files = _files(files)
    out = []
    order = 0
    for path, text in files.items():
        # Models returned by routes, or classes whose names end with Out/Response.
        for m in re.finditer(r"class\s+(\w*(?:Out|Response|Schema|Model)\w*)\s*\([^)]*\)\s*:\s*\n((?:[ \t]+.*\n?)*)", text):
            body = m.group(2)
            for field in _SENSITIVE_FIELDS:
                fm = re.search(r"\b" + field + r"\s*:", body)
                if fm and "exclude=True" not in body[fm.start():fm.start() + 120]:
                    order += 1
                    out.append(core.finding("VG7-PII", "high",
                                            f"Response model {m.group(1)} exposes {field}",
                                            path=path, line=text.count("\n", 0, m.start()) + 1, order=order))
        for field in _SENSITIVE_FIELDS:
            for m in re.finditer(r"""return\s*\{[^}]*['"]""" + field + r"""['"]\s*:""", text, re.S):
                if not re.search(r"exclude|pop\(", text[m.start():m.end() + 80]):
                    order += 1
                    out.append(core.finding("VG7-PII", "high", f"Route returns sensitive field {field}",
                                            path=path, line=text.count("\n", 0, m.start()) + 1, order=order))
    return out


def check_list_routes(files: dict[str, str]) -> list[core.Finding]:
    """P2-DB-05: list routes must declare a tenant filter."""
    import verigate.host as host
    out = []
    order = 0
    for r in host.find_routes(files):
        if r["method"] != "GET" or "{" in r["path"]:
            continue
        body = r.get("body", "")
        looks_like_list = re.search(r"(\.all\(\)|\.fetchall\(\)|list\(|return\s+\[|JSONResponse|\.objects\b|select\()", body)
        if looks_like_list and not re.search(r"(tenant_id|tenantId|current_tenant|same_tenant)", body):
            order += 1
            out.append(core.finding("VG7-TENANT", "high",
                                    f"List route GET {r['path']} has no tenant filter",
                                    path=r.get("path_file"), line=r.get("line"), order=order))
    return out


# ====================== cache (P2-CACHE-01, P2-CACHE-02) ======================

class Cache:
    """Content-hash + tool-version cache. Never trusted in ci."""

    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def key(content_hash: str, tools: dict[str, str]) -> str:
        raw = core.canonical_json({"content": content_hash,
                                   "tools": dict(sorted(tools.items()))})
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _file(self, key: str) -> Path:
        return self.dir / f"{key}.json"

    def put(self, key: str, result: dict, tools: dict[str, str]) -> None:
        payload = {"key": key, "tools": tools, "result": result}
        self._file(key).write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")

    def get(self, key: str, profile: str = "lite", tools: dict[str, str] | None = None):
        if profile == "ci":
            return None  # P2-CACHE-02: ci never trusts a local cache
        f = self._file(key)
        if not f.exists():
            return None
        try:
            payload = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if payload.get("key") != key:
            return None  # forged entry
        if tools is not None and payload.get("tools") != tools:
            return None
        return payload.get("result")


# ====================== suppressions (P2-SUPP-01) ======================

PROTECTED_RULE_PREFIXES = ("VG1-", "VG2-", "VG3-")


def _expiry_ts(value) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                return time.mktime(time.strptime(value, fmt))
            except ValueError:
                continue
    return None


def validate_suppression(s: dict) -> None:
    missing = [k for k in ("fingerprint", "reason", "owner", "expires") if not s.get(k)]
    if missing:
        raise ValueError(f"suppression needs {missing}")
    if not str(s["fingerprint"]).startswith("sha256:"):
        raise ValueError("suppression fingerprint must be sha256:<64 hex>")
    if _expiry_ts(s["expires"]) is None:
        raise ValueError("suppression expiry is not a date")


def apply_suppressions(findings: list[core.Finding], suppressions: list[dict],
                       now: float | None = None) -> dict:
    """P2-SUPP-01: suppressions need fingerprint, reason, owner and expiry.

    An expired suppression stops working and the finding returns. Blocking
    proof/approval/judge rules cannot be suppressed.
    """
    now = time.time() if now is None else now
    active = {}
    for s in suppressions:
        validate_suppression(s)
        if _expiry_ts(s["expires"]) <= now:
            continue
        active[s["fingerprint"]] = s
    remaining, applied = [], []
    for f in findings:
        s = active.get(f.fingerprint)
        if (s and f.status not in (core.Status.PASS,)
                and not (f.rule_id.startswith(PROTECTED_RULE_PREFIXES) and f.severity in ("high", "critical"))):
            applied.append({"fingerprint": f.fingerprint, "rule_id": f.rule_id,
                            "reason": s["reason"], "owner": s["owner"]})
        else:
            remaining.append(f)
    return {"remaining": remaining, "applied": applied}


# ====================== gate runner (P2-DEV-01) ======================

def run_gate_plugins(gates, ctx_factory, profile: str = "dev") -> dict:
    """Run gate plugins sequentially in lite, in parallel in dev/ci.

    Results and findings match a sequential run. A gate never starts a tool
    itself; this runner only orders plugin calls.
    """
    order = sorted(gates, key=lambda g: g.id)
    results: dict[str, core.GateResult] = {}

    def run_one(g):
        ctx = ctx_factory(g)
        plan = g.plan(ctx)
        return g.id, g.run(ctx, plan)

    if profile in ("dev", "ci") and len(order) > 1:
        with ThreadPoolExecutor(max_workers=min(4, len(order))) as pool:
            for gid, res in pool.map(run_one, order):
                results[gid] = res
    else:
        for g in order:
            results[g.id] = run_one(g)[1]
    status = core.Status(core.exit_code([r.status for r in results.values()]) == 0 and "pass" or
                         next(iter([r.status for r in results.values() if r.status != core.Status.PASS]),
                              core.Status.PASS))
    return {"results": results, "exit_code": core.exit_code([r.status for r in results.values()])}
