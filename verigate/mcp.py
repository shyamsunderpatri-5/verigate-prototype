"""P2-MCP-01 to P2-MCP-03: stdio MCP server with a fixed, safe tool list.

Only four tools exist:
  verigate_check, verigate_status, verigate_explain, verigate_request_dispute

No tool approves, suppresses, attests, edits policy or reads holdouts.
Workspace text is returned as data and marked untrusted.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

VERSION = "1.1.0"
ALLOWED_TOOLS = (
    "verigate_check",
    "verigate_status",
    "verigate_explain",
    "verigate_request_dispute",
)

TOOL_SPECS = [
    {"name": "verigate_check", "description": "Run the VeriGate judge on a submitted Impl.dfy and return the verdict.",
     "inputSchema": {"type": "object", "properties": {"impl_path": {"type": "string"}}, "required": ["impl_path"],
                     "additionalProperties": False}},
    {"name": "verigate_status", "description": "Return the stored verdict and approval status.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "verigate_explain", "description": "Explain one finding or rule by ID, as untrusted data.",
     "inputSchema": {"type": "object", "properties": {"rule_id": {"type": "string"}}, "required": ["rule_id"],
                     "additionalProperties": False}},
    {"name": "verigate_request_dispute", "description": "Ask a person to review a dispute. Never declares a dispute.",
     "inputSchema": {"type": "object", "properties": {"rule_id": {"type": "string"}, "reason": {"type": "string"}},
                     "required": ["rule_id"], "additionalProperties": False}},
]


def untrusted(data) -> dict:
    """Wrap workspace text as data, marked untrusted for an MCP client."""
    return {"untrusted": True, "contentType": "application/json", "data": data}


class MCPServer:
    """Pure request handler. ``serve_stdio`` wires it to stdin/stdout."""

    def __init__(self, *, check=None, status=None, explain=None, dispute_store: Path | None = None):
        # Callbacks let the core plug in without this module importing the judge.
        self.check = check or (lambda args: {"status": "inconclusive", "reason": "no judge connected"})
        self.status = status or (lambda args: {"approved": False})
        self.explain = explain or (lambda args: {"rule_id": args.get("rule_id"), "mapping": {}})
        self.dispute_store = Path(dispute_store) if dispute_store else None

    # ---------- JSON-RPC over MCP ----------

    def handle(self, req: dict) -> dict | None:
        if not isinstance(req, dict):
            return self._err(None, -32600, "invalid request")
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        if method == "initialize":
            return self._ok(rid, {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "verigate", "version": VERSION},
            })
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return self._ok(rid, {"tools": TOOL_SPECS})
        if method == "tools/call":
            return self._call(rid, params)
        if method == "ping":
            return self._ok(rid, {})
        # No administrative method exists.
        return self._err(rid, -32601, f"method not found: {method}")

    def _call(self, rid, params: dict) -> dict:
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in ALLOWED_TOOLS:
            return self._err(rid, -32602, f"unknown or forbidden tool: {name}")
        if not isinstance(args, dict):
            return self._err(rid, -32602, "arguments must be an object")
        if name == "verigate_check":
            if not isinstance(args.get("impl_path"), str):
                return self._err(rid, -32602, "impl_path is required")
            result = self.check({"impl_path": args["impl_path"]})
        elif name == "verigate_status":
            result = self.status({})
        elif name == "verigate_explain":
            result = self.explain({"rule_id": str(args.get("rule_id", ""))})
        else:  # verigate_request_dispute
            entry = {"rule_id": str(args.get("rule_id", "")),
                     "reason": str(args.get("reason", "")),
                     "status": "requested"}
            if self.dispute_store:
                self.dispute_store.parent.mkdir(parents=True, exist_ok=True)
                with self.dispute_store.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
            result = {"requested": True, "declared": False,
                      "note": "A person must review and decide; VeriGate never declares a dispute from a tool call."}
        return self._ok(rid, {"content": [{"type": "text", "text": json.dumps(untrusted(result), sort_keys=True)}],
                              "isError": False})

    @staticmethod
    def _ok(rid, result):
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    @staticmethod
    def _err(rid, code, message):
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}

    # ---------- stdio loop ----------

    def serve_stdio(self, stdin=None, stdout=None) -> None:
        stdin = stdin or sys.stdin
        stdout = stdout or sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except ValueError:
                resp = self._err(None, -32700, "parse error")
            else:
                resp = self.handle(req)
            if resp is not None:
                stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
                stdout.flush()


def main() -> None:
    server = MCPServer()
    server.serve_stdio()


if __name__ == "__main__":
    main()
