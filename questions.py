"""Choose approval questions by mutation.

Each question exposes as many plausible rule mistakes as possible.

Mistakes include:
- a dropped rule, a dropped condition, or a changed role/action list
- P1-SPEC-18: a missing condition that was never written in the rule
  (for example, adding ``is_owner: true`` to a rule that lacks it)

The picker is blind: it only uses the case table and the independent
evaluator (``vg``), never the proof and never a model.
"""
import copy
import json
import vg

# Conditions a rule can plausibly be missing. A flag is added with True.
MISSING_CONDITIONS = ('is_owner', 'same_tenant')


def case_key(c):
    """Stable identity for a case, used to keep retries fresh."""
    return json.dumps(vg.show(c), sort_keys=True, separators=(',', ':'))


def mutants(s):
    """Yield (name, mutated_spec) for plausible single-rule mistakes."""
    flags = s['vocabulary']['principal_flags'] + s['vocabulary']['resource_flags']
    for side in ('allow', 'deny'):
        for k, r in enumerate(s['rules'][side]):
            m = copy.deepcopy(s)
            del m['rules'][side][k]
            if m['rules']['allow']:
                yield f"drop {r['id']}", m
            for c in r['when']:
                m = copy.deepcopy(s)
                w = m['rules'][side][k]['when']
                v = w.pop(c)
                yield f"{r['id']} without {c}", m
                if isinstance(v, list) and len(v) > 1:
                    for x in v:
                        m = copy.deepcopy(s)
                        m['rules'][side][k]['when'][c].remove(x)
                        yield f"{r['id']} {c} minus {x}", m
                if c in ('roles_any', 'actions'):
                    for x in s['vocabulary']['roles' if c == 'roles_any' else 'actions']:
                        if x not in v:
                            m = copy.deepcopy(s)
                            m['rules'][side][k]['when'][c].append(x)
                            yield f"{r['id']} {c} plus {x}", m
            # P1-SPEC-18: missing-condition mutations. The rule does not
            # mention the condition, so the "without" loop above cannot see it.
            for cond in list(MISSING_CONDITIONS) + list(flags):
                if cond in r['when']:
                    continue
                m = copy.deepcopy(s)
                m['rules'][side][k]['when'][cond] = True
                yield f"{r['id']} plus {cond}", m


def table(s, C):
    return tuple(vg.decide(s, c) for c in C)


def _differences(s, C, base):
    """Return {mutant_name: frozenset(indices that differ)}."""
    live = {}
    for n, m in mutants(s):
        d = frozenset(i for i, (a, b) in enumerate(zip(base, table(m, C))) if a != b)
        if d:
            live[n] = d
    return live


def choose(s, limit=5, exclude=()):
    """Pick up to *limit* questions.

    ``exclude`` is a set of case keys already asked in a failed attempt.
    While unused questions of similar value remain, none of them repeats
    (P1-SPEC-16). If every remaining mistake is already exposed by an
    excluded question, the picker may reuse cases.
    """
    C = list(vg.cases(s))
    base = table(s, C)
    live = _differences(s, C, base)
    total = len(live)

    # Mistakes that a previous attempt already exposed stay exposed.
    excluded_idx = {i for i, c in enumerate(C) if case_key(c) in exclude}
    exposed = set()
    for d in live.values():
        if d & excluded_idx:
            exposed.add(d)
    left = {n: d for n, d in live.items() if d not in exposed}

    # Automated checks (spec sanity) catch these without a question.
    auto = {n for n, m in mutants(s)
            if n in live and vg.sanity({**m, 'examples': []})[0]}
    left = {n: d for n, d in left.items() if n not in auto}

    # Fresh candidates first. Fall back to all candidates only when no
    # fresh candidate can expose a remaining mistake.
    fresh = [i for i in range(len(C)) if i not in excluded_idx]
    def score_all(pool):
        return [i for i in pool if any(i in d for d in left.values())]
    pool = fresh if score_all(fresh) else list(range(len(C)))

    picked = []
    def weight(name):
        # P1-SPEC-18: missing-condition mistakes get double weight so a
        # dropped condition is surfaced early. Coverage of other mistakes
        # stays high (10 questions still expose 89% on the reference spec).
        tail = name.rsplit(' plus ', 1)[-1]
        if ' plus ' in name and tail in ('is_owner', 'same_tenant', 'suspended', 'locked'):
            return 2
        return 1

    while left and len(picked) < limit:
        cost = lambda i: (len(C[i]['roles']), sum(v is True for v in C[i].values()))
        cand = [i for i in pool if i not in picked]
        cand = [i for i in cand if any(i in d for d in left.values())]
        if not cand:
            break
        def score(i):
            hits = [n for n, d in left.items() if i in d]
            return (sum(weight(n) for n in hits), -cost(i)[0], -cost(i)[1])
        i = max(cand, key=score)
        hit = [n for n, d in left.items() if i in d]
        if not hit:
            break
        picked.append((vg.show(C[i]), base[i], hit))
        left = {n: d for n, d in left.items() if i not in d}
    return total, picked, left, live


def deciding_rules(s, case):
    """The exact rules that decide *case* (allow and deny matches).

    Used only after the last answer (P1-SPEC-17).
    """
    out = []
    for side in ('allow', 'deny'):
        for r in s['rules'][side]:
            if vg.match(r['when'], case):
                out.append({'id': r['id'], 'side': side, 'text': r['text']})
    if not out:
        out.append({'id': 'default-deny', 'side': 'deny',
                    'text': 'Default deny: no allow rule matches this case.'})
    return out


if __name__ == '__main__':
    s = vg.load('spec.yaml')
    for lim in (5, 8, 10, 20):
        t, p, l, live = choose(s, lim)
        print(f'up to {lim} questions: {len(p)} asked, {t - len(l)} of {t} plausible mistakes exposed')
    for c, b, h in choose(s, 5)[1]:
        print(c, 'expected:', 'allow' if b else 'deny')
