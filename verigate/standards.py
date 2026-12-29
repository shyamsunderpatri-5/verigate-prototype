"""Enterprise standards: SARIF 2.1.0, CWE/OWASP mapping, CycloneDX SBOM,
signed CI receipts (P3-STD-01 to P3-STD-04)."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path

from . import core

TOOL_NAME = "verigate"
TOOL_VERSION = "1.1.0"
OWASP_TOP10_EDITION = "2025"
OWASP_API_EDITION = "2023"


# ---------- P3-STD-02: rule mappings ----------

def map_rule(rule_id: str) -> dict:
    """Rule -> CWE, OWASP Top 10 (2025) and OWASP API Top 10 (2023).

    Every rule has a mapping or an explicit "none".
    """
    meta = core.RULE_META.get(rule_id)
    if meta is None:
        return {"rule_id": rule_id, "known": False, "cwe": [],
                "owasp_top10": {"edition": OWASP_TOP10_EDITION, "ids": []},
                "owasp_api": {"edition": OWASP_API_EDITION, "ids": []},
                "note": "none: rule has no published mapping"}
    top10, api = [], []
    for item in meta["owasp"]:
        (top10 if item[:1] == "A" and item[1:2].isdigit() else api).append(item)
    return {"rule_id": rule_id, "known": True, "cwe": list(meta["cwe"]),
            "owasp_top10": {"edition": OWASP_TOP10_EDITION, "ids": top10},
            "owasp_api": {"edition": OWASP_API_EDITION, "ids": api},
            "note": "none" if not meta["cwe"] and not meta["owasp"] else None}


# ---------- P3-STD-01: SARIF 2.1.0 ----------

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings: list[core.Finding], *, version: str = TOOL_VERSION,
             repo_root: str = "") -> dict:
    """SARIF 2.1.0 with correct lines and stable fingerprints."""
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        mapping = map_rule(f.rule_id)
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.rule_id},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "warning")},
                "properties": {
                    "cwe": mapping["cwe"],
                    "owaspTop10": mapping["owasp_top10"],
                    "owaspApi": mapping["owasp_api"],
                },
            }
        loc = None
        if f.path:
            rel = f.path
            if repo_root:
                try:
                    rel = str(Path(f.path).resolve().relative_to(Path(repo_root).resolve()))
                except ValueError:
                    rel = f.path
            rel = rel.replace("\\", "/")
            loc = {"physicalLocation": {
                "artifactLocation": {"uri": rel},
                "region": {"startLine": max(1, int(f.line or 1))},
            }}
        result = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "partialFingerprints": {"verigateFingerprint": f.fingerprint},
            "properties": {"severity": f.severity, "status": f.status.value},
        }
        if loc:
            result["locations"] = [loc]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": version,
                                "informationUri": "https://verigate.pages.dev",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }


def validate_sarif(sarif: dict) -> None:
    if sarif.get("version") != "2.1.0":
        raise ValueError("SARIF must be 2.1.0")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF needs at least one run")
    for run in runs:
        if not run.get("tool", {}).get("driver", {}).get("name"):
            raise ValueError("SARIF run needs a tool driver")
        for r in run.get("results", []):
            if not r.get("ruleId") or not r.get("message", {}).get("text"):
                raise ValueError("SARIF result needs ruleId and message")
            if not r.get("partialFingerprints"):
                raise ValueError("SARIF result needs a stable fingerprint")
            for loc in r.get("locations", []):
                line = loc["physicalLocation"]["region"]["startLine"]
                if not isinstance(line, int) or line < 1:
                    raise ValueError("SARIF line must be >= 1")


# ---------- P3-STD-03: CycloneDX SBOM ----------

def build_sbom(name: str, version: str, dependencies: list[dict],
               toolchain: list[dict]) -> dict:
    """CycloneDX 1.5 JSON for the app and VeriGate's toolchain."""
    components = []
    for d in list(dependencies) + list(toolchain):
        comp = {"type": "library", "name": d["name"], "version": str(d.get("version", "0"))}
        if d.get("purl"):
            comp["purl"] = d["purl"]
        elif d.get("ecosystem") and d.get("name"):
            comp["purl"] = f"pkg:{d['ecosystem']}/{d['name']}@{comp['version']}"
        if d.get("sha256"):
            comp["hashes"] = [{"alg": "SHA-256", "content": d["sha256"]}]
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": "urn:uuid:" + hashlib.sha256(
            (name + version + json.dumps(components, sort_keys=True)).encode()).hexdigest()[:32],
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": [{"vendor": "VeriGate", "name": "verigate", "version": TOOL_VERSION}],
            "component": {"type": "application", "name": name, "version": version},
        },
        "components": components,
    }


def validate_sbom(sbom: dict) -> None:
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        raise ValueError("SBOM must be CycloneDX 1.5")
    for key in ("version", "metadata", "components"):
        if key not in sbom:
            raise ValueError(f"SBOM missing {key}")
    for c in sbom["components"]:
        if not c.get("type") or not c.get("name") or not c.get("version"):
            raise ValueError("SBOM component needs type, name and version")
    if not sbom["metadata"].get("component"):
        raise ValueError("SBOM metadata needs the app component")


# ---------- P3-STD-04: signed CI receipts ----------

def signing_payload(repo: str, commit: str, payload: dict) -> str:
    """RFC 8785 canonical JSON bound to repository and commit."""
    return core.canonical_json({"repo": repo, "commit": commit, "payload": payload})


def sign_receipt(payload: dict, *, repo: str, commit: str, key: bytes | str) -> dict:
    """Sign with the CI provider's short-lived identity.

    In this offline build the identity is an HMAC key supplied by the CI
    job (for example from an OIDC exchange). A key on a laptop proves
    nothing, so only the ci profile may call this.
    """
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not key:
        raise ValueError("signing key is empty")
    data = signing_payload(repo, commit, payload).encode("utf-8")
    sig = hmac.new(key, data, hashlib.sha256).hexdigest()
    receipt = {"schema": core.RECEIPT_VERSION, "payload": payload,
               "signature": {"algorithm": "hmac-sha256", "repo": repo, "commit": commit,
                             "value": sig}}
    return receipt


def verify_signed_receipt(receipt: dict, *, repo: str, commit: str, key: bytes | str) -> bool:
    """One changed byte, another repository or another commit fails verification."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    sig = receipt.get("signature")
    if not isinstance(sig, dict) or sig.get("algorithm") != "hmac-sha256":
        return False
    if sig.get("repo") != repo or sig.get("commit") != commit:
        return False
    data = signing_payload(repo, commit, receipt.get("payload", {})).encode("utf-8")
    want = hmac.new(key, data, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, str(sig.get("value", "")))


def sign_and_store(payload: dict, receipts_dir: str | Path, *, repo: str, commit: str,
                   key: bytes | str) -> dict:
    """ci-only: assurance becomes isolated and the receipt is signed."""
    p = dict(payload)
    p["assurance"] = "isolated"
    receipt = sign_receipt(p, repo=repo, commit=commit, key=key)
    receipts_dir = Path(receipts_dir)
    receipts_dir.mkdir(parents=True, exist_ok=True)
    name = hashlib.sha256(receipt["signature"]["value"].encode()).hexdigest()[:16] + ".json"
    (receipts_dir / name).write_text(json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8")
    return receipt
