"""Choose approval questions by mutation: each one should expose as many plausible rule mistakes as possible."""
import copy,vg
def mutants(s):
    for side in('allow','deny'):
        for k,r in enumerate(s['rules'][side]):
            m=copy.deepcopy(s); del m['rules'][side][k]
            if m['rules']['allow']: yield f"drop {r['id']}",m
            for c in r['when']:
                m=copy.deepcopy(s); w=m['rules'][side][k]['when']; v=w.pop(c)
                yield f"{r['id']} without {c}",m
                if isinstance(v,list) and len(v)>1:
                    for x in v:
                        m=copy.deepcopy(s); m['rules'][side][k]['when'][c].remove(x); yield f"{r['id']} {c} minus {x}",m
                if c in('roles_any','actions'):
                    for x in s['vocabulary']['roles' if c=='roles_any' else 'actions']:
                        if x not in v: m=copy.deepcopy(s); m['rules'][side][k]['when'][c].append(x); yield f"{r['id']} {c} plus {x}",m
def table(s,C): return tuple(vg.decide(s,c) for c in C)
def choose(s,limit=5):
    C=list(vg.cases(s)); base=table(s,C); live={}
    for n,m in mutants(s):
        d=frozenset(i for i,(a,b) in enumerate(zip(base,table(m,C))) if a!=b)
        if d: live[n]=d
    total=len(live); auto={n for n,m in mutants(s) if n in live and vg.sanity({**m,'examples':[]})[0]}
    left={n:d for n,d in live.items() if n not in auto}; picked=[]
    while left and len(picked)<limit:
        cost=lambda i:(len(C[i]['roles']),sum(v is True for v in C[i].values()))
        i=max(range(len(C)),key=lambda i:(sum(i in d for d in left.values()),-cost(i)[0],-cost(i)[1]))
        hit=[n for n,d in left.items() if i in d]
        if not hit: break
        picked.append((vg.show(C[i]),base[i],hit)); left={n:d for n,d in left.items() if i not in d}
    return total,picked,left,live
if __name__=='__main__':
    s=vg.load('spec.yaml')
    for lim in (5,8,10,20):
        t,p,l,live=choose(s,lim); print(f'up to {lim} questions: {len(p)} asked, {t-len(l)} of {t} plausible mistakes exposed')
    for c,b,h in choose(s,5)[1]: print(c,'expected:','allow' if b else 'deny')
