"""Import-boundary tests.

- The independent evaluator / question layer must not use the Dafny generator.
- Judge and gate modules must never import a draft driver or a model SDK,
  so no gate can reach a model.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EVALUATOR_MODULES = ["questions.py", "verigate/approval.py", "verigate/pricing.py",
                     "verigate/properties.py"]

GATE_MODULES = ["judge.py", "scan.py", "verigate/core.py", "verigate/host.py",
                "verigate/static.py", "verigate/dast.py", "verigate/mutation.py",
                "verigate/isolation.py", "verigate/ci.py", "verigate/standards.py",
                "verigate/replay.py", "verigate/mcp.py"]

MODEL_SDKS = ["import openai", "import anthropic", "import boto3", "google.generativeai",
              "from openai", "from anthropic"]


def _src(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_evaluator_does_not_use_dafny_generator():
    for rel in EVALUATOR_MODULES:
        src = _src(rel)
        assert "dafny" not in src.lower(), f"{rel} must not depend on the Dafny generator"
        assert "import drivers" not in src and "from . import drivers" not in src


def test_gates_never_import_draft_drivers_or_model_sdks():
    for rel in GATE_MODULES:
        src = _src(rel)
        assert "verigate.drivers" not in src and "import drivers" not in src, rel
        for sdk in MODEL_SDKS:
            assert sdk not in src, f"{rel} must not import a model SDK ({sdk})"


def test_pricing_has_no_vg_dependency_at_all():
    src = _src("verigate/pricing.py")
    assert "import vg" not in src and "from vg" not in src
