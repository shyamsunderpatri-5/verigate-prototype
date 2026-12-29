"""P3-DAST-01 to P3-DAST-08: red-team probes against the running app.

Targets must be loopback or containers VeriGate created. Probe results are
compared with the approved decision table. Write probes only run against a
database created in the same run.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.request
from urllib.parse import urlparse

import vg
from . import core


# ---------- P3-DAST-01 / P3-DAST-02: target guard ----------

def _is_loopback_ip(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def check_target(url: str, allowed_containers: tuple[str, ...] = (), resolver=None) -> dict:
    """Targets must be loopback or containers VeriGate created.

    Every DNS answer and redirect is checked. External hosts are refused.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return {"ok": False, "reason": "only http/https targets"}
    host = parsed.hostname or ""
    if host in allowed_containers:
        return {"ok": True, "host": host, "kind": "verigate-container"}
    if host in ("localhost", "127.0.0.1", "::1"):
        return {"ok": True, "host": host, "kind": "loopback"}
    resolver = resolver or socket.getaddrinfo
    try:
        infos = resolver(host, None)
    except Exception:
        return {"ok": False, "reason": f"cannot resolve {host}"}
    addresses = {info[4][0] for info in infos}
    if addresses and all(_is_loopback_ip(a) for a in addresses):
        return {"ok": True, "host": host, "kind": "loopback-dns"}
    return {"ok": False, "reason": f"target {host} is not loopback or a VeriGate container"}


def check_redirect(from_url: str, location: str, allowed_containers: tuple[str, ...] = ()) -> dict:
    target = location if "://" in location else None
    if target is None:
        from urllib.parse import urljoin
        target = urljoin(from_url, location)
    return check_target(target, allowed_containers)


NETWORK_FLAGS = ["--network", "none"]


def assert_no_default_route(interfaces: list[dict]) -> bool:
    return not any(i.get("default") or i.get("gateway") or i.get("routes") == "default"
                   for i in interfaces)


# ---------- HTTP client ----------

def http_client(base_url: str, timeout: float = 5.0):
    def client(method: str, path: str, identity: dict | None = None, body: dict | None = None):
        url = base_url.rstrip("/") + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if identity:
            req.add_header("X-User", str(identity.get("name", "")))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "ignore")
                status = resp.status
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "ignore")
            status = e.code
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = raw
        return {"status": status, "json": payload}
    return client


# ---------- P3-DAST-03 / P3-DAST-04: identity probes ----------

def _case_for(spec: dict, user: dict | None, action: str, obj: dict) -> dict:
    flags_p = {f: bool((user or {}).get(f, False)) for f in spec["vocabulary"]["principal_flags"]}
    flags_r = {f: bool(obj.get(f, False)) for f in spec["vocabulary"]["resource_flags"]}
    roles = set((user or {}).get("roles", []))
    c = {"action": action, "roles": roles,
         "same_tenant": bool(user) and user.get("tenant") == obj.get("tenant"),
         "is_owner": bool(user) and user.get("id") == obj.get("owner"),
         **flags_p, **flags_r}
    return c


def run_identity_probes(client, spec: dict, users: dict, obj: dict,
                        routes: list[dict] | None = None, doc_path_param: str = "doc_id") -> dict:
    """Call each route as owner, same-tenant non-owner, other tenant and anonymous.

    Every status is compared with the approved decision table. A wrong allow
    or a wrong deny is a finding. Writes run only on the run's own database.
    """
    routes = routes or [r for r in spec["surface"]["routes"] if doc_path_param in r["path"]]
    findings = []
    replay = []
    order = 0
    owner = users.get("owner", {})
    for route in routes:
        method, path, action = route["method"].upper(), route["path"], route["action"]
        concrete = path.replace("{" + doc_path_param + "}", str(obj["id"]))
        for label in ("owner", "same_tenant", "other_tenant", "anonymous"):
            user = None if label == "anonymous" else users.get(label, {})
            case = _case_for(spec, user, action, obj)
            expected = vg.decide(spec, case)
            body = {"doc_id": obj["id"]} if method in ("PATCH", "PUT", "POST") else None
            try:
                resp = client(method, concrete, user, body)
            except Exception as exc:
                resp = {"status": 0, "json": {"error": str(exc)}}
            actual = 200 <= int(resp.get("status", 0)) < 300 or resp.get("status") in (301, 302)
            if actual != expected:
                order += 1
                kind = "wrong allow" if actual else "wrong deny"
                findings.append(core.finding(
                    "VG8-BOLA", "critical",
                    f"{method} {path} as {label} ({user.get('name') if user else 'anonymous'}): "
                    f"{kind} (status {resp.get('status')}), decision table says "
                    f"{'allow' if expected else 'deny'}",
                    path=path, order=order))
                if actual and not expected:
                    replay.append({
                        "object": obj["id"],
                        "first_request": {"identity": owner.get("name"),
                                          "request": f"{method} {concrete}"},
                        "second_request": {"identity": (user or {}).get("name", "anonymous"),
                                           "request": f"{method} {concrete}",
                                           "response": resp},
                    })
    return {"findings": findings, "replay": replay,
            "status": core.Status.FAIL if findings else core.Status.PASS,
            "exit_code": 1 if findings else 0}


# ---------- P3-DAST-05: list route leak ----------

def check_list_leak(client, routes: list[dict], users: dict, objects: list[dict]) -> list[core.Finding]:
    findings = []
    order = 0
    for route in routes:
        if route["method"].upper() != "GET" or "{" in route["path"]:
            continue
        for label in ("owner", "same_tenant", "other_tenant"):
            user = users.get(label)
            if not user:
                continue
            resp = client("GET", route["path"], user)
            data = resp.get("json")
            ids = []
            if isinstance(data, list):
                ids = [d.get("id") if isinstance(d, dict) else d for d in data]
            elif isinstance(data, dict):
                ids = [d.get("id") for d in data.get("items", []) if isinstance(d, dict)]
            leaked = [oid for oid in ids
                      if any(o["id"] == oid and o.get("tenant") != user.get("tenant") for o in objects)]
            if leaked:
                order += 1
                findings.append(core.finding(
                    "VG8-LEAK", "critical",
                    f"GET {route['path']} as {label} returned other tenant objects: {leaked}",
                    path=route["path"], order=order))
    return findings


# ---------- P3-DAST-06: routes missing from the API schema ----------

def check_openapi(code_routes: list[dict], openapi: dict) -> list[core.Finding]:
    paths = set((openapi or {}).get("paths", {}))
    out = []
    order = 0
    for r in code_routes:
        if r["path"] not in paths:
            order += 1
            out.append(core.finding("VG8-SCHEMA", "medium",
                                    f"Route {r['method'].upper()} {r['path']} is registered in code but absent from OpenAPI",
                                    path=r.get("file"), order=order))
    return out


# ---------- P3-DAST-07 / P3-DAST-08: optional fuzzers ----------

def schemathesis_available() -> bool:
    import importlib.util
    import shutil
    return bool(shutil.which("schemathesis") or importlib.util.find_spec("schemathesis") is not None)


def schemathesis_command(url: str, seed: int) -> list[str]:
    """OpenAPI or GraphQL schema URL; fixed seed for replay."""
    return ["schemathesis", "run", url, "--checks", "all",
            "--hypothesis-seed", str(seed), "--max-examples", "50"]


def _parse_junit_failures(xml_text: str, base_url: str) -> list[dict]:
    import re
    import xml.etree.ElementTree as ET
    out = []
    root = ET.fromstring(xml_text)
    cases = root.iter("testcase")
    for tc in cases:
        failure = tc.find("failure")
        if failure is None:
            failure = tc.find("error")
        if failure is None:
            continue
        text = (failure.get("message", "") + "\n" + (failure.text or ""))
        status_m = re.search(r"\b(5\d\d)\b", text)
        if not status_m:
            continue
        method_m = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text)
        path_m = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s\]'\"]*)", text)
        method = method_m.group(1) if method_m else "GET"
        path = path_m.group(2) if path_m else (tc.get("name") or "/")
        curl_m = re.search(r"curl\s+[^\n]+", text)
        curl = curl_m.group(0).strip() if curl_m else f"curl -X {method} '{base_url.rstrip('/')}{path}'"
        out.append({"method": method, "path": path, "status": int(status_m.group(1)),
                    "curl": curl})
    return out


def _default_schemathesis_runner(url: str, seed: int, timeout_s: int) -> list[dict]:
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path
    exe = shutil.which("schemathesis")
    if not exe:
        raise FileNotFoundError("schemathesis is not installed")
    with tempfile.TemporaryDirectory(prefix="verigate-schema-") as tmp:
        report = Path(tmp) / "report.xml"
        args = [exe] + schemathesis_command(url, seed)[1:] + ["--junit-xml", str(report)]
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
        if not report.exists():
            raise RuntimeError(f"schemathesis produced no report (exit {p.returncode})")
        return _parse_junit_failures(report.read_text(encoding="utf-8", errors="ignore"), url)


def schemathesis_check(openapi_url: str, *, seed: int = 0, runner=None,
                       timeout_s: int = 120, schema_kind: str = "openapi",
                       allowed_containers: tuple[str, ...] = ()) -> dict:
    """P3-DAST-07: fuzz OpenAPI or GraphQL; any 5xx blocks, with a seed and a curl command."""
    import shutil
    guard = check_target(openapi_url, allowed_containers)
    if not guard["ok"]:
        return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                "reason": f"schemathesis target refused: {guard['reason']}"}
    if runner is None:
        if not shutil.which("schemathesis"):
            return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                    "reason": "schemathesis is not installed", "seed": seed}
        runner = lambda url, s: _default_schemathesis_runner(url, s, timeout_s)
    try:
        records = runner(openapi_url, seed) or []
    except Exception as exc:
        return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                "reason": f"schemathesis run failed: {str(exc)[:160]}", "seed": seed}
    findings, repros = [], []
    base = openapi_url.split("?", 1)[0]
    if base.endswith(("openapi.json", "/openapi.yaml")):
        base = base.rsplit("/", 1)[0]
    for rec in records:
        try:
            status = int(rec.get("status") or rec.get("status_code") or 0)
        except (TypeError, ValueError):
            continue
        if not (500 <= status <= 599):
            continue
        method = str(rec.get("method", "GET")).upper()
        path = str(rec.get("path", "/"))
        curl = rec.get("curl") or f"curl -X {method} '{base.rstrip('/')}{path}'"
        repros.append({"method": method, "path": path, "status": status,
                       "seed": seed, "curl": curl})
        findings.append(core.finding(
            "VG8-5XX", "high",
            f"Schemathesis found HTTP {status} for {method} {path} (seed {seed}); repro: {curl}",
            path=path, order=len(findings) + 1))
    return {"status": core.Status.FAIL if findings else core.Status.PASS,
            "exit_code": 1 if findings else 0, "findings": findings,
            "seed": seed, "schema_kind": schema_kind, "repros": repros}


def nuclei_command(target: str, templates_dir: str) -> list[str]:
    """No template updates and no out-of-band callbacks."""
    return ["nuclei", "-target", target, "-templates", str(templates_dir),
            "-disable-update-check", "-no-interactsh", "-jsonl"]


def verify_template_pins(templates_dir: str, manifest: dict) -> str | None:
    """Return the first template that does not match its pinned SHA-256."""
    import hashlib
    from pathlib import Path
    root = Path(templates_dir)
    for rel, want in sorted(manifest.items()):
        p = root / rel
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != str(want):
            return rel
    return None


def _default_nuclei_runner(target: str, templates_dir: str, args: list[str], timeout_s: int) -> list[dict]:
    import subprocess
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
    records = []
    for line in (p.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    if not records and p.returncode != 0 and (p.stderr or "").strip():
        raise RuntimeError(p.stderr.strip().splitlines()[0][:160])
    return records


def nuclei_check(target: str, templates_dir: str, *, pinned: bool = True, runner=None,
                 timeout_s: int = 120, pin_manifest: dict | None = None) -> dict:
    """P3-DAST-08: pinned, reviewed templates only; no updates and no OOB callbacks."""
    import shutil
    from pathlib import Path
    if not pinned:
        return {"status": core.Status.FAIL, "exit_code": 1,
                "findings": [core.finding("VG8-BOLA", "high", "unpinned nuclei template set refused", order=1)]}
    if pin_manifest is not None:
        bad = verify_template_pins(templates_dir, pin_manifest)
        if bad is not None:
            return {"status": core.Status.FAIL, "exit_code": 1,
                    "findings": [core.finding("VG8-BOLA", "high",
                                              f"nuclei template pin mismatch: {bad}", order=1)]}
    args = nuclei_command(target, templates_dir)
    if runner is None:
        exe = shutil.which("nuclei")
        if not exe:
            return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                    "reason": "nuclei not installed"}
        if not Path(templates_dir).is_dir():
            return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                    "reason": "nuclei templates directory missing"}
        args[0] = exe
        runner = lambda t, d, a: _default_nuclei_runner(t, d, a, timeout_s)
    try:
        raw = runner(target, str(templates_dir), args)
        if isinstance(raw, str):
            raw = [json.loads(l) for l in raw.splitlines() if l.strip()]
        records = raw or []
    except Exception as exc:
        return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                "reason": f"nuclei run failed: {str(exc)[:160]}", "command": args}
    findings = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        tid = rec.get("template-id") or rec.get("template_id") or "unknown"
        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
        sev = str(info.get("severity") or rec.get("severity") or "medium").lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        matched = str(rec.get("matched-at") or rec.get("matched_at") or rec.get("host") or target)
        findings.append(core.finding(
            "VG8-NUCLEI", sev, f"Nuclei template {tid} matched {matched} ({sev})",
            path=matched, order=len(findings) + 1))
    return {"status": core.Status.FAIL if findings else core.Status.PASS,
            "exit_code": 1 if findings else 0, "findings": findings, "command": args}
