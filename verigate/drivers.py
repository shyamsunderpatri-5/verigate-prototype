"""Draft drivers: handoff, template, acp and cloud API endpoints.

A driver only produces text. The judge treats every driver the same.
P2-DRAFT-01 (acp) and P2-DRAFT-02 (Bedrock, Vertex, Foundry) are optional:
a missing, hung or signed-out agent falls back to the template.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import vg
from . import core


@dataclass
class DraftResult:
    impl: str
    origin: str          # "model" | "template"
    driver: str          # handoff | cli | acp | api | template
    reason: str | None = None


def template_impl(spec: dict) -> str:
    return vg.dafny(spec)[1]


def make_result(spec: dict, impl: str | None, driver: str, reason: str | None = None) -> DraftResult:
    """P1-DRAFT-05: the judge compares with its template, so origin is 1determined."""
    tmpl = template_impl(spec)
    if not impl or not impl.strip():
        return DraftResult(tmpl, "template", driver, reason)
    origin = "template" if impl == tmpl else "model"
    return DraftResult(impl, origin, driver, reason)


# ---------- handoff (P1: accepts only a submitted path) ----------

def accept_handoff(path: str | Path, spec_root: str | Path) -> str:
    """Accept only a regular .dfy path inside the spec folder.

    Symlinks and paths outside the spec folder are refused.
    """
    root = Path(spec_root).resolve()
    p = Path(path)
    if p.is_symlink():
        raise PermissionError("symlinked drafts are refused")
    resolved = p.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PermissionError("draft path leaves the spec folder") from exc
    if not resolved.is_file():
        raise FileNotFoundError(f"draft not found: {path}")
    if resolved.suffix != ".dfy":
        raise ValueError("only Impl.dfy is accepted from a driver")
    return resolved.read_text(encoding="utf-8")


def handoff_draft(spec: dict, path: str | Path, spec_root: str | Path) -> DraftResult:
    return make_result(spec, accept_handoff(path, spec_root), "handoff")


# ---------- acp driver (P2-DRAFT-01) ----------

class AcpDriver:
    """A JSON-RPC ACP client over stdio, started in an empty scratch folder.

    Every file, terminal and permission request from the agent is refused.
    """

    def __init__(self, command: list[str] | None = None, *, timeout_s: int = 60):
        self.command = command or ["opencode", "acp"]
        self.timeout_s = timeout_s

    def available(self) -> bool:
        exe = self.command[0]
        return bool(shutil.which(exe) or (Path(exe).exists() and exe != "opencode"))

    def draft(self, spec: dict, prompt: str) -> DraftResult:
        if not self.available():
            return make_result(spec, None, "acp", "acp agent not found; template used")
        scratch = Path(tempfile.mkdtemp(prefix="verigate-acp-"))
        env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
        proc = None
        try:
            proc = subprocess.Popen(self.command, cwd=scratch, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=env)
            text = self._session(proc, spec, prompt, scratch)
            return make_result(spec, text, "acp")
        except Exception as exc:  # missing, hung, signed-out or malformed agent
            return make_result(spec, None, "acp", f"acp failed: {exc}; template used")
        finally:
            if proc and proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
            shutil.rmtree(scratch, ignore_errors=True)

    def _send(self, proc, obj) -> None:
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def _session(self, proc, spec, prompt, scratch) -> str:
        deadline = time.monotonic() + self.timeout_s
        nxt = 0

        def call(method, params):
            nonlocal nxt
            nxt += 1
            rid = nxt
            self._send(proc, {"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("acp agent timed out")
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("acp agent closed stdout")
                msg = json.loads(line)
                if msg.get("id") == rid and ("result" in msg or "error" in msg):
                    if "error" in msg:
                        raise RuntimeError(f"acp error: {msg['error']}")
                    return msg.get("result", {})
                # A server-to-client request: refuse it, never grant access.
                if "method" in msg and msg.get("id") is not None:
                    self._refuse(proc, msg)

        call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
        sess = call("session/new", {"cwd": str(scratch), "mcpServers": []})
        sid = sess.get("sessionId", "s1")
        # The prompt carries only the rules and types, never repository content.
        rules = vg.dafny(spec)[0] if spec else ""
        result = call("session/prompt", {"sessionId": sid,
                                        "prompt": [{"type": "text", "text": prompt + "\n\nSpec:\n" + rules}]})
        # Some agents return text in the prompt result; others stream updates.
        text = ""
        if isinstance(result, dict):
            for item in result.get("content", []) or []:
                if isinstance(item, dict) and item.get("type") == "text":
                    text += item.get("text", "")
            if result.get("stopReason") == "end_turn" and isinstance(result.get("output"), str):
                text = result["output"]
        return text

    def read(self, prompt: str) -> str | None:
        """English-only reading for P1-SPEC-07, same isolation as a draft."""
        if not self.available():
            return None
        scratch = Path(tempfile.mkdtemp(prefix="verigate-acp-read-"))
        env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
        proc = None
        try:
            proc = subprocess.Popen(self.command, cwd=scratch, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=env)
            return self._session(proc, None, prompt, scratch) or None
        except Exception:
            return None
        finally:
            if proc and proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
            shutil.rmtree(scratch, ignore_errors=True)

    def _refuse(self, proc, msg: dict) -> None:
        method = str(msg.get("method", ""))
        rid = msg.get("id")
        if method == "session/request_permission":
            outcome = {"outcome": {"outcome": "cancelled"}}
            self._send(proc, {"jsonrpc": "2.0", "id": rid, "result": outcome})
        else:
            # Any fs/*, terminal/* or unknown request is refused.
            self._send(proc, {"jsonrpc": "2.0", "id": rid,
                              "error": {"code": -32000, "message": "refused by VeriGate"}})


# ---------- cloud API driver (P2-DRAFT-02) ----------

CLOUD_ENV = {
    "bedrock": ("AWS_REGION", "AWS_PROFILE"),
    "vertex": ("GOOGLE_CLOUD_PROJECT", "GOOGLE_APPLICATION_CREDENTIALS"),
    "foundry": ("AZURE_AI_ENDPOINT",),
}


def cloud_config(provider: str, model: str, *, env: dict | None = None) -> dict:
    """Validate a cloud endpoint configuration. No static key is stored on disk."""
    env = os.environ if env is None else env
    if provider not in CLOUD_ENV:
        raise ValueError(f"unknown cloud provider {provider!r}")
    alternatives = CLOUD_ENV[provider]
    if any(env.get(k) for k in alternatives):
        return {"provider": provider, "model": model, "identity": "cloud",
                "credential_env": None}
    raise PermissionError(f"{provider} needs the organization's cloud identity; set one of {alternatives}")


class ApiDriver:
    """Gateway, direct key, or cloud endpoint (Bedrock, Vertex, Foundry).

    The credential reaches the drafting step only. When a provider is not
    reachable, the run falls back to the template and records why.
    """

    def __init__(self, provider: str = "gateway", model: str = "set-me", *,
                 base_url: str = "", credential_env: str = "VERIGATE_LLM_CREDENTIAL",
                 env: dict | None = None):
        self.provider = provider
        self.model = model
        self.base_url = base_url
        self.credential_env = credential_env
        self.env = os.environ if env is None else env

    def config(self) -> dict:
        if self.provider in CLOUD_ENV:
            return cloud_config(self.provider, self.model, env=self.env)
        if self.provider in ("gateway", "anthropic", "openai"):
            if self.provider == "gateway" and not self.base_url:
                raise ValueError("gateway endpoint needs base_url")
            # For a direct key, read the credential only at draft time.
            return {"provider": self.provider, "model": self.model, "identity": "key",
                    "credential_env": self.credential_env}
        raise ValueError(f"unknown provider {self.provider!r}")

    def draft(self, spec: dict, prompt: str, feedback: str | None = None) -> DraftResult:
        try:
            self.config()
        except (ValueError, PermissionError) as exc:
            return make_result(spec, None, "api", f"{exc}; template used")
        # The optional SDK is not installed here: report a clear fallback.
        return make_result(spec, None, "api", "api endpoint unavailable in this build; template used")

    def read(self, prompt: str) -> str | None:
        """English-only reading (P1-SPEC-07). No SDK endpoint in this build."""
        return None


# ---------- cli driver (P1-DRAFT-06) ----------

CLI_AGENTS = ("codex", "claude", "cursor", "antigravity", "gemini", "opencode")
_CLI_EXE = {"codex": "codex", "claude": "claude", "cursor": "agent",
            "antigravity": "agy", "gemini": "gemini", "opencode": "opencode"}
ANTIGRAVITY_MAX_PROMPT_BYTES = 30000

ANTIGRAVITY_DENY = {
    "permissions": {
        "deny": ["*", "read_file", "write_file", "edit_file", "run_command",
                 "web_fetch", "web_search", "mcp"],
    }
}
OPENCODE_DENY = {
    "$schema": "https://opencode.ai/config.json",
    "permission": {"*": "deny", "read": "deny", "edit": "deny", "bash": "deny",
                   "webfetch": "deny", "task": "deny"},
}


def _cli_env() -> dict:
    """Keep only basic OS variables so the agent uses its own sign-in."""
    keep = ("PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "HOME", "USERPROFILE",
            "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP")
    return {k: os.environ[k] for k in keep if k in os.environ}


def cli_argv(agent: str, prompt: str, scratch: str | Path) -> tuple[list[str], str | None]:
    """Build the exact read-only/no-tool command from PRD section 9.

    Returns (argv, stdin_text). Antigravity gets the prompt as an argument.
    """
    scratch = Path(scratch)
    if agent == "codex":
        return ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check",
                "--ephemeral", "--ignore-user-config", "--ignore-rules", "-"], prompt
    if agent == "claude":
        return ["claude", "-p", "--tools", "", "--strict-mcp-config"], prompt
    if agent == "cursor":
        return ["agent", "-p", "--mode", "ask", "--sandbox", "enabled", "--trust"], prompt
    if agent == "antigravity":
        settings = scratch / "antigravity-deny.json"
        settings.write_text(json.dumps(ANTIGRAVITY_DENY, indent=2), encoding="utf-8")
        return ["agy", "--mode", "plan", "--sandbox", "--disable-slash-commands",
                "--settings", str(settings), "-p", prompt], None
    if agent == "gemini":
        return ["gemini", "--approval-mode", "plan", "--sandbox"], prompt
    if agent == "opencode":
        (scratch / "opencode.jsonc").write_text(json.dumps(OPENCODE_DENY, indent=2), encoding="utf-8")
        return ["opencode", "run"], prompt
    raise ValueError(f"unknown cli agent {agent!r}")


class CliDriver:
    """Optional cli driver (P1-DRAFT-06): empty scratch folder, read-only/no tools.

    Missing, hung or signed-out agents fall back to template with a reason.
    An empty stdout from an agent that exits 0 also falls back, with a record.
    """

    def __init__(self, agent: str = "codex", *, timeout_s: int = 60, executable=None):
        if agent not in CLI_AGENTS:
            raise ValueError(f"unknown cli agent {agent!r}")
        self.agent = agent
        self.timeout_s = timeout_s
        self.executable = executable  # optional path or argv prefix for tests

    def available(self) -> bool:
        if self.executable:
            first = self.executable[0] if isinstance(self.executable, (list, tuple)) else self.executable
            return bool(shutil.which(first) or Path(first).exists())
        return bool(shutil.which(_CLI_EXE[self.agent]))

    def _argv(self, prompt: str, scratch: Path) -> tuple[list[str], str | None]:
        argv, stdin = cli_argv(self.agent, prompt, scratch)
        if self.executable:
            prefix = list(self.executable) if isinstance(self.executable, (list, tuple)) else [self.executable]
            argv = prefix + argv[1:]
        return argv, stdin

    def _run(self, prompt: str) -> tuple[str | None, str | None]:
        """Return (stdout_text, failure_reason). Never raises for agent faults."""
        if not self.available():
            return None, f"{self.agent} CLI not found; template used"
        if self.agent == "antigravity" and len(prompt.encode("utf-8")) > ANTIGRAVITY_MAX_PROMPT_BYTES:
            return None, "prompt is too large for antigravity CLI; template used"
        scratch = Path(tempfile.mkdtemp(prefix="verigate-cli-"))
        proc = None
        try:
            argv, stdin = self._argv(prompt, scratch)
            proc = subprocess.Popen(
                argv, cwd=str(scratch), env=_cli_env(), text=True,
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                out, err = proc.communicate(input=stdin, timeout=self.timeout_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=5)
                except Exception:
                    pass
                return None, f"{self.agent} CLI timed out after {self.timeout_s}s; template used"
            if proc.returncode != 0:
                detail = core.redact((err or "").strip().splitlines()[0] if (err or "").strip() else "")
                return None, (f"{self.agent} CLI exited {proc.returncode} (signed out or failed)"
                              + (f": {detail[:160]}" if detail else "") + "; template used")
            text = out or ""
            if not text.strip():
                return None, f"{self.agent} CLI exited 0 but returned an empty draft; template used"
            return text, None
        except Exception as exc:
            return None, f"{self.agent} CLI failed: {core.redact(str(exc))[:160]}; template used"
        finally:
            if proc and proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
            shutil.rmtree(scratch, ignore_errors=True)

    def draft(self, spec: dict, prompt: str) -> DraftResult:
        text, reason = self._run(prompt)
        return make_result(spec, text, "cli", reason)

    def read(self, prompt: str) -> str | None:
        """English-only reading for P1-SPEC-07 using the same isolated run."""
        text, _reason = self._run(prompt)
        return text


def second_reader(driver):
    """Return a callable(prompt)->str for a configured cli, acp or api driver.

    No driver means the approval record says "skipped".
    """
    if driver is None:
        return None
    read = getattr(driver, "read", None)
    if callable(read):
        return read
    if callable(driver):
        return driver
    return None
