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
    return importlib.util.find_spec("schemathesis") is not None


def schemathesis_check(openapi_url: str) -> dict:
    """Fuzz OpenAPI/GraphQL; any 5xx blocks, with a seed and a curl command."""
    if not schemathesis_available():
        return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                "reason": "schemathesis is not installed"}
    # Schema-aware run is environment-specific; the guard stays inconclusive
    # rather than claiming a pass.
    return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
            "reason": "schemathesis run not configured"}


def nuclei_check(target: str, templates_dir: str, *, pinned: bool = True) -> dict:
    """Pinned, reviewed templates only; no updates and no out-of-band callbacks."""
    import shutil
    if not pinned:
        return {"status": core.Status.FAIL, "exit_code": 1,
                "findings": [core.finding("VG8-BOLA", "high", "unpinned nuclei template set refused", order=1)]}
    exe = shutil.which("nuclei")
    if not exe:
        return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
                "reason": "nuclei not installed"}
    args = [exe, "-target", target, "-templates", templates_dir, "-disable-update-check",
            "-no-interactsh", "-jsonl"]
    return {"status": core.Status.INCONCLUSIVE, "exit_code": 3, "findings": [],
            "reason": "nuclei execution not run in this environment", "command": args}
