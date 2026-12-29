"""VeriGate Phase 1-3 extensions.

The modules here build on the Phase 1 prototype in the repository root:

- ``verigate.core``       Gate API, exit-code precedence, findings, receipts, schemas
- ``verigate.approval``   P1-SPEC-11 to P1-SPEC-17 (ticket cases, blind approval)
- ``verigate.pricing``    P2-DOM-01 to P2-DOM-03 (pricing domain)
- ``verigate.static``     Phase 2 static gates (hygiene, bloat, supply, DB, cache)
- ``verigate.runtime``    MCP, drivers, isolation, CI trust, live DB, DAST, mutation
- ``verigate.standards``  SARIF, CWE/OWASP mapping, SBOM, signed receipts, TS target
- ``verigate.host``       Host-code rules and secret scan (Phase 1 H01-H03, S01)
- ``verigate.replay``     25-case replay benchmark
"""
__version__ = "1.1.0"
GATE_API = "1.0"
