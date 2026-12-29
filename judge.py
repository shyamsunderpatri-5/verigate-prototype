"""Prototype judge: sanity, pre-scan, audit, prove, translate, package, exhaustive check."""
import os,sys,re,csv,subprocess,shutil,pathlib,importlib,json,time
import vg; from uuid import UUID
import scan as sc
D=os.environ.get('DAFNY','dafny'); LIMIT=20000000
FL='--cores 1 --resource-limit {} --verification-time-limit 60 --enforce-determinism --track-print-effects'.format(LIMIT).split()
def prescan(t):
    f=[(r,x,l) for r,x,l in sc.scan(t,allowed_include='\0')]
    tk=list(sc.lex(t))
    for k,(x,l) in enumerate(tk):
        if not x.isascii(): f.append(('VG3-ASCII',x,l))
        if x=='module' and tk[k+1][0] not in('Impl','Proofs'): f.append(('VG3-MODULE',tk[k+1][0],l))
    if not t.isascii() and not any(r=='VG3-ASCII' for r,_,_ in f): 
        pass
    return f
def dafny(d,*a): 
    p=subprocess.run([D,*a],cwd=d,capture_output=True,text=True); return p.returncode,p.stdout+p.stderr
def exhaustive(s,pkgdir,name):
    sys.path.insert(0,str(pkgdir)); [sys.modules.pop(m) for m in list(sys.modules) if m.split('.')[0]==name]; importlib.invalidate_caches()
    m=importlib.import_module(name); sys.path.pop(0); v=s['vocabulary']; bad=[]; n=0
    reps=[(1,2),("a","b"),(UUID(int=1),UUID(int=2))]
    for c in vg.cases(s):
        for x,y in reps:
            p=m.Principal(id=x,tenant=x,roles=frozenset(m.Role(r) for r in c['roles']),**{k:c[k] for k in v['principal_flags']})
            r=m.Resource(owner_id=x if c['is_owner'] else y,tenant=x if c['same_tenant'] else y,**{k:c[k] for k in v['resource_flags']})
            n+=1; g=m.decide(p,m.Action(c['action']),r)
            if g is not vg.decide(s,c): bad.append((c,g))
    if bad:
        c,g=min(bad,key=lambda b:(len(b[0]['roles']),sum(v is True for v in b[0].values()))); return n,len(bad),{**vg.show(c),'got':'allow' if g else 'deny','policy':'deny' if g else 'allow'}
    return n,0,None
def judge(s,impl,work):
    w=pathlib.Path(work); shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True)
    f,un,_=vg.sanity(s)
    if f: return 2,f
    spec,tmpl,har=vg.dafny(s); (w/'Spec.dfy').write_text(spec);(w/'Harness.dfy').write_text(har);(w/'Impl.dfy').write_text(impl or tmpl)
    F=['Spec.dfy','Impl.dfy','Harness.dfy']
    b=prescan(impl or tmpl)
    if b: return 1,sorted({(r,x) for r,x,_ in b})
    c,o=dafny(w,'audit',*F,'--report-format','md','--report-file','a.md')
    rows=[l for l in (w/'a.md').read_text().splitlines()[2:] if l.strip()] if (w/'a.md').exists() else []
    if c: return 1,[('VG1-SYNTAX',o[:160])]
    if rows: return 1,[('VG3-AUDIT',rows[0])]
    c,o=dafny(w,'translate','py',*F,'--include-runtime','--output','build/x',*FL,'--log-format','csv;LogFileName=v.csv')
    R=list(csv.DictReader(open(w/'v.csv'))) if (w/'v.csv').exists() else []
    # a starved solver can report an ordinary failure, so compare the count with the limit
    if 'out of resource' in o or 'timed out' in o or any(r['TestResult.Outcome']!='Passed' and int(r['TestResult.ResourceCount'])>=LIMIT for r in R): return 3,[('VG1-RESOURCE',)]
    if c==4:
        dafny(w,'translate','py',*F,'--include-runtime','--output','dbg/x','--no-verify')
        try: vg.package(s,w/'dbg/x-py',w/'dbgpkg'/s['surface']['package']); wit=exhaustive(s,w/'dbgpkg',s['surface']['package'])
        except Exception as e: wit=repr(e)
        rule='VG1-UNPROVEN' if isinstance(wit,tuple) and wit[1]==0 else 'VG1-PROOF'
        return 1,[(rule,re.findall(r'^(\S+): Error: (.*)$',o,re.M)[:1],wit)]
    if c: return 1,[('VG1-SYNTAX',(re.findall(r'(?:Error|Warning).*',o) or [o])[0][:150])]
    ok={r['TestResult.DisplayName'].split(' ')[0].split('(')[0] for r in csv.DictReader(open(w/'v.csv')) if r['TestResult.Outcome']=='Passed'}
    want={'Harness.Check_Decide'}|{f"Harness.Check_{i['id']}" for i in s['invariants']}
    if not want<=ok: return 1,[('VG3-COVER',sorted(want-ok))]
    vg.package(s,w/'build/x-py',w/'pkg'/s['surface']['package'])
    n,b,x=exhaustive(s,w/'pkg',s['surface']['package'])
    return (1,[('VG1-TRANSLATION',b,x)]) if b else (0,[f'{n} exhaustive checks agree'])
