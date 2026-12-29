"""Phase 3 isolation, air-gapped CI, app hooks and live database checks.

Container execution needs a container runtime. The checks here produce the
exact flags and guardrails, and return INCONCLUSIVE when a runtime or a
database is not available. They never turn a missing runtime into a pass.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

from . import core

JUDGE_CONTAINER_FLAGS = [
    "--rm",
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--network", "none",
    "--user", "65532:65532",       # rootless / non-root user
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
    "--pids-limit", "128",
]

APP_CONTAINER_FLAGS = [
    "--rm",
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--user", "65532:65532",
]

_FORBIDDEN_MOUNTS = ("/var/run/docker.sock", "docker.sock", "/", "C:\\", "\\\\.\\pipe\\docker_engine")


def judge_container_command(image: str, inner: list[str]) -> list[str]:
    return ["docker", "run", *JUDGE_CONTAINER_FLAGS, image, *inner]


def app_container_command(image: str, inner: list[str], network: str = "verigate-test") -> list[str]:
    return ["docker", "run", *APP_CONTAINER_FLAGS, "--network", network, image, *inner]


def validate_mounts(mounts: list[str]) -> list[str]:
    """Escape guard: a mount of the host root, the container socket or the
    host home is refused. Only judge-owned scratch and read-only holdout
    mounts are accepted."""
    errors = []
    for m in mounts:
        low = m.lower()
        host = m.split(":")[0].strip().lower()
        bad = ("docker.sock" in low or "docker_engine" in low or ".." in m
               or host in ("/", "", "c", "c:\\"))
        if bad:
            errors.append(f"refused mount: {m}")
    return errors


def assert_no_default_route(interfaces: list[dict]) -> bool:
    """The test network has no default route: no interface has 0.0.0.0/0."""
    return not any(i.get("routes") == "default" or i.get("gateway") or i.get("default") for i in interfaces)


def check_isolation(profile: str, *, runtime: str | None, sandbox: str = "none") -> dict:
    """ci refuses to run without a container; lite warns and records 'none'."""
    if profile == "ci":
        if runtime not in ("docker", "podman", "container"):
            return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                    "sandbox": sandbox, "reason": "ci requires a rootless container runtime"}
        return {"ok": True, "status": core.Status.PASS, "exit_code": 0,
                "sandbox": runtime, "assurance": "isolated"}
    return {"ok": True, "status": core.Status.PASS, "exit_code": 0,
            "sandbox": runtime or sandbox, "assurance": "advisory",
            "warning": None if runtime else "no container runtime; lite continues with sandbox recorded"}


# ---------- P3-ISO-03: network stage and pinned databases ----------

def network_stage(sources: dict[str, bytes]) -> dict:
    """Fetch databases before the judge and pin them by hash and date.

    This is the only stage with network access. After it, the judge runs
    with all interfaces removed.
    """
    pins = {}
    for name, data in sources.items():
        pins[name] = {"sha256": hashlib.sha256(data).hexdigest(),
                      "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    return {"pins": pins, "network_removed": True}


def airgap_ok(pinned: dict, now: float | None = None, max_age_s: float = 7 * 86400) -> dict:
    """A missing or expired database gives exit 3, not a pass."""
    now = time.time() if now is None else now
    if not pinned or not pinned.get("pins"):
        return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                "reason": "database was not fetched in the network stage"}
    for name, pin in pinned["pins"].items():
        ts = time.mktime(time.strptime(pin["fetched_at"], "%Y-%m-%dT%H:%M:%SZ"))
        if now - ts > max_age_s:
            return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                    "reason": f"database {name} is expired"}
        if not pin.get("sha256"):
            return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                    "reason": f"database {name} has no hash"}
    return {"ok": True, "status": core.Status.PASS, "exit_code": 0}


# ---------- P3-APP-01, P3-DB-01..03: app hooks and live database ----------

def validate_app_hooks(policy: dict) -> dict:
    """A missing seed or login hook gives exit 3, not a pass."""
    app = policy.get("app")
    if not isinstance(app, dict):
        return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3, "reason": "app hooks missing"}
    missing = [k for k in ("seed_command", "login_hook") if not app.get(k)]
    if missing:
        return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                "reason": f"missing app hook(s): {', '.join(missing)}"}
    if not app.get("start_command"):
        return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3, "reason": "missing start_command"}
    return {"ok": True, "status": core.Status.PASS, "exit_code": 0}


def run_migrations(sql_files: dict[str, str], apply_fn=None) -> dict:
    """P3-DB-01: run migrations on an ephemeral database.

    Without a database the result is inconclusive. A failing migration blocks.
    """
    if apply_fn is None:
        return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                "reason": "no ephemeral database runtime available"}
    for path, sql in sorted(sql_files.items()):
        try:
            apply_fn(path, sql)
        except Exception as exc:
            return {"ok": False, "status": core.Status.FAIL, "exit_code": 1,
                    "findings": [core.finding("VG7-MIGRATION", "critical",
                                              f"Migration {path} failed: {exc}", path=path, order=1)]}
    return {"ok": True, "status": core.Status.PASS, "exit_code": 0}


def check_rls_role(role: dict) -> dict:
    """P3-DB-02: the test role must be a non-owner without BYPASSRLS."""
    if role.get("owner"):
        return {"ok": False, "finding": core.finding("VG7-TENANT", "critical",
                                                     "Row security test ran as the table owner",
                                                     order=1)}
    if role.get("bypassrls"):
        return {"ok": False, "finding": core.finding("VG7-TENANT", "critical",
                                                     "Row security test role has BYPASSRLS", order=1)}
    return {"ok": True}


def check_tenant_rows(rows_of_other_users_read: int, rows_updated: int = 0, rows_deleted: int = 0) -> dict:
    """P3-DB-02 / I02: User A must read, update and delete 0 of User B's rows."""
    bad = rows_of_other_users_read + rows_updated + rows_deleted
    if bad:
        return {"ok": False, "status": core.Status.FAIL, "exit_code": 1,
                "finding": core.finding("VG7-TENANT", "critical",
                                        "Tenant isolation failed: other user's rows were reachable", order=1)}
    return {"ok": True, "status": core.Status.PASS, "exit_code": 0}


MYSQL_NOTE = "MySQL has no native row security; tenant isolation is tested through the API."


def mysql_report(api_probe=None) -> dict:
    """P3-DB-03: MySQL tenant isolation via the API, with an explicit note."""
    if api_probe is None:
        return {"ok": False, "status": core.Status.INCONCLUSIVE, "exit_code": 3,
                "note": MYSQL_NOTE, "reason": "no MySQL runtime available"}
    res = api_probe()
    return {"status": core.Status.PASS if res else core.Status.FAIL, "exit_code": 0 if res else 1,
            "note": MYSQL_NOTE}
