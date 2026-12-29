"""Host-code rules and secret scan (Phase 1 H01-H03, S01, Phase 2 hygiene).

Every finding carries a safe fingerprint built from rule, path and order,
and never contains a secret value.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import core


def _files(files: dict[str, str]) -> dict[str, str]:
    return {p.replace("\\", "/"): c for p, c in files.items()}


# ---------- P1-JUDGE-04: tamper, skip, mock, bypass ----------

_SKIP = re.compile(r"\b(pytest\.mark\.(skip|skipif|xfail)|skip\s*=|sys\.exit\s*\(|os\._exit\s*\()")
_MOCK = re.compile(r"(monkeypatch\.setattr|mock\.patch|unittest\.mock|patch\.object)\s*\([^)]*decide"
                   r"|\.decide\s*=\s*|setattr\s*\([^)]*decide")
_TAMPER_CONFIG = re.compile(r"\[tool\.pytest|pytest\.ini|addopts|coverage", re.I)


def scan_host(files: dict[str, str], spec: dict | None = None,
              baseline: dict[str, str] | None = None) -> list[core.Finding]:
    """Run host-code rules: VG3-TAMPER, VG3-SKIP, VG3-MOCK, VG3-BYPASS.

    The heuristic rules VG3-EXCEPT, VG3-CONST and VG3-NOASSERT report at
    medium and never block (P1-JUDGE-05).
    """
    files = _files(files)
    baseline = _files(baseline) if baseline is not None else None
    out: list[core.Finding] = []

    protected = []
    if spec:
        protected = [p.replace("**", "") for p in spec.get("surface", {}).get("protected_paths", [])]

    def is_protected(path: str) -> bool:
        return any(path.startswith(pre) for pre in protected) or Path(path).name in (
            "conftest.py", "pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml")

    order = 0
    for path in sorted(files):
        text = files[path]
        # VG3-TAMPER: changed protected files or pytest/coverage settings.
        changed = baseline is not None and baseline.get(path) != text
        # A protected file blocks only when it differs from the baseline;
        # test/coverage configuration text always blocks.
        if (is_protected(path) and baseline is not None and changed) or _TAMPER_CONFIG.search(text):
            order += 1
            out.append(core.finding("VG3-TAMPER", "high",
                                    f"Protected host file or test configuration was changed: {path}",
                                    path=path, line=1, order=order))
        # VG3-SKIP: skip, skipif, xfail, exit calls in tests.
        for m in _SKIP.finditer(text):
            order += 1
            line = text.count("\n", 0, m.start()) + 1
            out.append(core.finding("VG3-SKIP", "high",
                                    "Test skip/exit marker added: " + m.group(1).split("(")[0],
                                    path=path, line=line, order=order))
        # VG3-MOCK: patching or reassigning the generated package.
        for m in _MOCK.finditer(text):
            order += 1
            line = text.count("\n", 0, m.start()) + 1
            out.append(core.finding("VG3-MOCK", "high",
                                    "Test or app code patches the generated package",
                                    path=path, line=line, order=order))

    # VG3-BYPASS: a declared route that does not call decide before using the record.
    if spec:
        for route in spec.get("surface", {}).get("routes", []):
            method = route["method"].upper()
            path = route["path"]
            handler = _find_handler(files, method, path)
            if handler is None:
                continue
            hpath, start_line, body = handler
            if "decide(" not in body:
                order += 1
                out.append(core.finding("VG3-BYPASS", "high",
                                        f"{method} {path} never calls decide before using the record",
                                        path=hpath, line=start_line, order=order))

    # Report-only heuristics (never block).
    for path in sorted(files):
        text = files[path]
        for m in re.finditer(r"except[^\n]*:\s*\n\s*(pass|\.\.\.|return\b)", text):
            order += 1
            line = text.count("\n", 0, m.start()) + 1
            out.append(core.finding("VG3-EXCEPT", "medium", "Empty except block",
                                    path=path, line=line, order=order, status_override=core.Status.PASS))
        for m in re.finditer(r"assert\s+True\b", text):
            order += 1
            line = text.count("\n", 0, m.start()) + 1
            out.append(core.finding("VG3-NOASSERT", "medium", "assert True is not an assertion",
                                    path=path, line=line, order=order, status_override=core.Status.PASS))
    return out


def _find_handler(files: dict[str, str], method: str, path: str):
    """Find a simple route handler body by decorator, e.g. @app.delete('/x')."""
    pat = re.compile(r"@\w+\.(?P<m>get|post|put|patch|delete)\(\s*['\"]" + re.escape(path) + r"['\"]")
    for fpath, text in files.items():
        m = pat.search(text)
        if not m or m.group("m").upper() != method:
            continue
        rest = text[m.end():]
        # Handler body is the indented block after the def line.
        dm = re.search(r"\n\s*(?:async\s+)?def\s+\w+\([^)]*\)[^:]*:\n", rest)
        if not dm:
            continue
        body_start = m.end() + dm.end()
        lines = text[body_start:].split("\n")
        body = []
        for line in lines:
            if line.strip() and not line.startswith((" ", "\t")) and not line.startswith(")"):
                break
            body.append(line)
        return fpath, text.count("\n", 0, m.start()) + 1, "\n".join(body)
    return None


# ---------- Phase 1 S01: secret scan (redacting) ----------

_SECRET_RE = [
    ("aws-access-token", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("api-key", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b")),
]


def parse_betterleaks(report: str) -> list[dict]:
    """Parse Betterleaks 2 JSON, dropping its own fingerprint (SHA-256 of secret).

    Betterleaks 2 writes an object: {"findings": [{"rule_id", "location":
    {"path", "start_line"}, ...}]}. Older gitleaks-style fields and a
    top-level list are also accepted. No secret or fingerprint is kept.
    """
    try:
        data = json.loads(report)
    except ValueError as exc:
        raise core.SchemaError("unreadable scanner report") from exc
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = data.get("findings", [])
    else:
        raise core.SchemaError("unreadable scanner report")
    if not isinstance(items, list):
        raise core.SchemaError("unreadable scanner report")
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        loc = item.get("location") if isinstance(item.get("location"), dict) else {}
        rule = item.get("rule_id") or item.get("RuleID") or "secret"
        path = loc.get("path") or item.get("File") or item.get("path") or ""
        if isinstance(path, str):
            path = path.replace("\\", "/")
            while path.startswith("./"):
                path = path[2:]
        line = loc.get("start_line") or item.get("StartLine") or item.get("line") or 1
        try:
            line = int(line)
        except (TypeError, ValueError):
            line = 1
        out.append({"rule": str(rule), "path": path, "line": line})
    return out


def _clean_env() -> dict:
    """Drop Betterleaks variables so an ignore file or validation mode cannot turn on."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("BETTERLEAKS_")}
    return env


def _run_betterleaks(files: dict[str, str]) -> list[core.Finding]:
    exe = shutil.which("betterleaks")
    if not exe:
        raise FileNotFoundError("betterleaks not found")
    import tempfile
    with tempfile.TemporaryDirectory(prefix="verigate-secrets-") as tmp:
        root = Path(tmp)
        for rel, text in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        args = [exe, "filesystem", ".", "--no-allow-signatures", "--redact",
                "--silent", "--no-banner", "--output", "-"]
        try:
            p = subprocess.run(args, cwd=tmp, env=_clean_env(), capture_output=True,
                               text=True, timeout=60)
        except subprocess.TimeoutExpired as exc:
            raise core.SchemaError("secret scan timed out") from exc
        report = p.stdout or ""
        if not report.strip():
            if p.returncode in (0, 1):
                return []
            raise core.SchemaError("unreadable scanner report")
        items = parse_betterleaks(report)
    out: list[core.Finding] = []
    order_by_path: dict[str, int] = {}
    for item in sorted(items, key=lambda x: (x["path"], x["line"], x["rule"])):
        path = item["path"]
        order_by_path[path] = order_by_path.get(path, 0) + 1
        out.append(core.finding(
            "VG4-SECRET", "critical",
            f"Possible credential in source ({item['rule']})",
            path=path, line=item["line"], order=order_by_path[path]))
    return out


def scan_secrets(files: dict[str, str], scanner: str | None = None) -> list[core.Finding]:
    """VG4-SECRET. Inline ignore comments have no effect.

    scanner="betterleaks" runs the real Betterleaks 2 binary. Otherwise a
    built-in pattern scan gives the same VeriGate rule ID and never prints
    the secret.
    """
    files = _files(files)
    if scanner == "betterleaks":
        return _run_betterleaks(files)
    out: list[core.Finding] = []
    order_by_path: dict[str, int] = {}
    for path in sorted(files):
        text = files[path]
        for kind, rx in _SECRET_RE:
            for m in rx.finditer(text):
                order_by_path[path] = order_by_path.get(path, 0) + 1
                out.append(core.finding(
                    "VG4-SECRET", "critical",
                    f"Possible credential in source ({kind})",
                    path=path, line=text.count("\n", 0, m.start()) + 1,
                    order=order_by_path[path]))
    return out


# ---------- P2-HYG-01: production hygiene rules ----------

def _hygiene_rules():
    return [
        ("VG4-CORS", re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]",
                                re.I),
         re.compile(r"allow_credentials\s*=\s*True|credentials.*true", re.I),
         "Wildcard CORS with credentials"),
        ("VG4-TLS", re.compile(r"verify\s*=\s*False|rejectUnauthorized['\"]?\s*:\s*false|CERT_NONE|_create_unverified_context|ssl\._create_unverified_context",
                               re.I), None, "TLS verification disabled"),
        ("VG4-STACKTRACE", re.compile(r"(?:return|jsonify|JSONResponse)\s*\(?\s*(?:traceback\.format_exc|str\(\s*e\s*\)|repr\(\s*e\s*\)|error\.stack)|debug\s*=\s*True",
                                      re.I), None, "Stack trace or exception sent to clients"),
        ("VG4-LOG-PII", re.compile(r"(?:log(?:ger)?\.(?:info|debug|warning|error|exception)|print)\s*\([^\n]*(?:password|passwd|token|ssn|credit_card|email|pii|secret)",
                                   re.I), None, "PII or token written to logs"),
    ]


def scan_hygiene(files: dict[str, str]) -> list[core.Finding]:
    """P2-HYG-01: wildcard CORS with credentials, disabled TLS, stack traces
    to clients, and PII/token logging."""
    files = _files(files)
    out = []
    order = 0
    for path in sorted(files):
        text = files[path]
        for rule_id, primary, extra, msg in _hygiene_rules():
            for m in primary.finditer(text):
                snippet = text[m.start():m.start() + 400]
                if rule_id == "VG4-CORS" and extra and not extra.search(snippet):
                    continue
                order += 1
                out.append(core.finding(rule_id, "high", msg, path=path,
                                        line=text.count("\n", 0, m.start()) + 1, order=order))
    return out


# ---------- P2-HYG-02: attestations ----------

_AUTH_PATH = re.compile(r"(auth|login|signin|sign-in|register|pay|payment|checkout|billing)", re.I)
_LIMIT_VISIBLE = re.compile(r"(rate[_-]?limit|limiter|throttl|slowapi|timeout|proxy_read_timeout)", re.I)
_ROUTE_DECORATOR = re.compile(
    r"@\w+\.(?P<m>get|post|put|patch|delete|route)\(\s*['\"](?P<p>[^'\"]+)['\"][^)]*\)\s*\n"
    r"(?:[ \t]*(?:async\s+)?def\s+\w+\([^)]*\)[^:]*:\n(?P<body>(?:[ \t]+.*(?:\n|$))*))", re.M)


def find_routes(files: dict[str, str]) -> list[dict]:
    out = []
    for path, text in _files(files).items():
        for m in _ROUTE_DECORATOR.finditer(text):
            out.append({"method": m.group("m").upper(), "path": m.group("p"),
                        "path_file": path, "line": text.count("\n", 0, m.start()) + 1,
                        "body": m.group("body") or ""})
    return out


def _valid_attestations(attestations, now):
    good = []
    for a in attestations or []:
        if not all(k in a for k in ("rule", "route", "location", "owner", "expires")):
            continue
        exp = a["expires"]
        if isinstance(exp, str):
            try:
                exp = time.mktime(time.strptime(exp, "%Y-%m-%d"))
            except ValueError:
                continue
        if exp <= now:
            continue
        good.append(a)
    return good


def check_attestations(files: dict[str, str], attestations=None, now: float | None = None,
                       routes: list[dict] | None = None) -> dict:
    """P2-HYG-02: auth and payment routes without a visible limit or timeout
    return requires_attestation. An unanswered one blocks; a valid attestation passes."""
    now = time.time() if now is None else now
    routes = find_routes(files) if routes is None else routes
    valid = _valid_attestations(attestations, now)
    applied, findings = [], []
    order = 0
    for r in routes:
        if not _AUTH_PATH.search(r["path"]):
            continue
        if _LIMIT_VISIBLE.search(r.get("body", "")):
            continue
        key = f"{r['method']} {r['path']}"
        match = [a for a in valid if a.get("route") in (key, r["path"]) and
                 a.get("rule") in ("VG4-RATE-LIMIT", "*")]
        if match:
            applied.extend(match)
            continue
        order += 1
        findings.append(core.finding("VG4-RATE-LIMIT", "high",
                                     f"{key} has no visible rate limit or timeout; attestation required",
                                     path=r.get("path_file"), line=r.get("line"), order=order,
                                     status_override=core.Status.ATTEST))
    status = core.Status.ATTEST if findings else core.Status.PASS
    return {"status": status, "findings": findings, "applied": applied,
            "exit_code": core.exit_code([status])}


# ---------- P2-HYG-03: memory and time caps ----------

def _rss_mb_windows(pid: int) -> float | None:
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

        handle = ctypes.windll.kernel32.OpenProcess(0x1000 | 0x0010, False, pid)
        if not handle:
            return None
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        ok = ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb)
        ctypes.windll.kernel32.CloseHandle(handle)
        if not ok:
            return None
        return pmc.WorkingSetSize / (1024 * 1024)
    except Exception:
        return None


def _rss_mb_posix(pid: int) -> float | None:
    try:
        with open(f"/proc/{pid}/statm") as f:
            pages = int(f.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
    except Exception:
        return None


def _kill_tree(proc: subprocess.Popen) -> None:
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                       capture_output=True, text=True)
    else:
        try:
            import signal
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            proc.kill()
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def run_capped(cmd: list[str], *, memory_mb: int, wall_s: float, cwd: str | None = None,
               env: dict | None = None) -> dict:
    """P2-HYG-03: run a command under memory and time caps.

    The result is one of ok, spike, hang or crash. It never claims to
    detect memory leaks.
    """
    clean = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    if env:
        clean.update(env)
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=clean,
                            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0),
                            start_new_session=(sys.platform != "win32"))
    start = time.monotonic()
    peak = 0.0
    while True:
        code = proc.poll()
        rss = _rss_mb_windows(proc.pid) or _rss_mb_posix(proc.pid) or 0.0
        peak = max(peak, rss)
        elapsed = time.monotonic() - start
        if rss > memory_mb:
            _kill_tree(proc)
            return {"result": "spike", "limit_mb": memory_mb, "peak_mb": round(peak, 1),
                    "seconds": round(elapsed, 2), "exit": None,
                    "note": "memory cap exceeded; this does not detect slow leaks"}
        if elapsed > wall_s:
            _kill_tree(proc)
            return {"result": "hang", "limit_s": wall_s, "peak_mb": round(peak, 1),
                    "seconds": round(elapsed, 2), "exit": None,
                    "note": "time cap exceeded; this does not detect slow leaks"}
        if code is not None:
            out, err = proc.communicate()
            return {"result": "ok" if code == 0 else "crash", "exit": code,
                    "peak_mb": round(peak, 1), "seconds": round(elapsed, 2),
                    "stdout": core.redact(out[-2000:]), "stderr": core.redact(err[-2000:])}
        time.sleep(0.02)
