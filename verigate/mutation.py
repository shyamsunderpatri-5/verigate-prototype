"""P3-MUT-01 and P3-MUT-02: mutation testing."""
from __future__ import annotations

import ast
import copy
import textwrap

import questions as picker
import vg
from . import core


class _Flipper(ast.NodeTransformer):
    """Flip one comparison or boolean operator at a chosen node index."""

    _CMP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt,
            ast.LtE: ast.Gt, ast.Gt: ast.LtE, ast.Is: ast.IsNot, ast.IsNot: ast.Is}

    def __init__(self, target: int):
        self.target = target
        self.counter = -1

    def visit_Compare(self, node):
        self.generic_visit(node)
        for i, op in enumerate(node.ops):
            if type(op) in self._CMP:
                self.counter += 1
                if self.counter == self.target:
                    node.ops[i] = self._CMP[type(op)]()
                    return node
        return node

    def visit_BoolOp(self, node):
        self.generic_visit(node)
        self.counter += 1
        if self.counter == self.target:
            node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
        return node


def _mutants(source: str):
    """Yield (mutant_id, mutated_source) for one file."""
    tree = ast.parse(source)
    counters = {}
    # Count mutable nodes first by walking with the same order as _Flipper.
    n = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            n += sum(1 for op in node.ops if type(op) in _Flipper._CMP)
        elif isinstance(node, ast.BoolOp):
            n += 1
    for i in range(n):
        cloned = copy.deepcopy(tree)
        _Flipper(i).visit(cloned)
        ast.fix_missing_locations(cloned)
        yield i, ast.unparse(cloned)


def mutation_score(files: dict[str, str], changed_files: list[str], run_tests,
                   threshold: float = 0.8, equivalents=()) -> dict:
    """P3-MUT-01: changed-file host mutation score.

    ``run_tests(files)`` returns True when the tests pass. A mutant is killed
    when the tests fail. Build fails below the configured score.
    """
    total = killed = 0
    survivors = []
    for path in changed_files:
        if path not in files or path in equivalents:
            continue
        for mid, mutated in _mutants(files[path]):
            key = f"{path}:{mid}"
            if key in equivalents:
                continue
            total += 1
            trial = dict(files)
            trial[path] = mutated
            try:
                passed = bool(run_tests(trial))
            except Exception:
                passed = False  # a crash counts as killed
            if passed:
                survivors.append(key)
            else:
                killed += 1
    score = 1.0 if total == 0 else killed / total
    ok = score >= threshold
    findings = []
    if not ok:
        findings.append(core.finding("VG9-MUTATION", "high",
                                     f"Host mutation score {score:.2f} is below {threshold:.2f}; "
                                     f"survivors: {', '.join(survivors[:5])}", order=1))
    return {"score": score, "killed": killed, "total": total, "survivors": survivors,
            "threshold": threshold, "ok": ok, "findings": findings,
            "exit_code": 0 if ok else 1}


def spec_rule_mutant_scoring(spec: dict, integration_tests: dict[str, list[tuple[dict, bool]]]) -> dict:
    """P3-MUT-02: integration tests are scored against rule mutants from spec.yaml.

    A route whose tests pass under a mutated rule is reported as untested.
    """
    untested = []
    reported = []
    all_cases = list(vg.cases(spec))
    base_table = [vg.decide(spec, c) for c in all_cases]
    for target, cases in integration_tests.items():
        for name, mutant in picker.mutants(spec):
            # The mutant differs somewhere in the decision table...
            differs = any(mut != base for mut, base in
                          zip((vg.decide(mutant, c) for c in all_cases), base_table))
            if not differs:
                continue
            # ...but every integration test case still passes under it.
            all_pass = all(vg.decide(mutant, case) == expected for case, expected in cases)
            if differs and all_pass:
                untested.append({"target": target, "mutant": name})
                reported.append(core.finding("VG9-MUTATION", "medium",
                                             f"Integration tests for {target} still pass when rule mistake "
                                             f"'{name}' is present", order=len(reported) + 1))
                break
    return {"untested": untested, "findings": reported, "complete": not untested}
