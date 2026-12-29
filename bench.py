"""Runs the 13 Phase 1 replay cases that do not need host code or a secret scanner."""
import copy,os,shutil,sys,time
import judge,vg
S=vg.load('spec.yaml'); T=vg.dafny(S)[1]; AT=vg.A.format('S.')
def impl(body,proof='{}',ens='ensures I.Decide(p, a, r) == S.Decision(p, a, r)',extra=''):
    return f"module Impl {{\n  import S = Spec\n  predicate Decide{vg.T}({AT}) {{\n{body}\n  }}\n}}\nmodule Proofs {{\n  import S = Spec\n  import I = Impl\n  {extra}\n  lemma Decide_Correct<Id, Tenant>({AT})\n    {ens}\n  {proof}\n}}\n"
GOOD='''    if p.suspended || p.tenant != r.tenant then false
    else match a
      case Action_read => S.Role_viewer in p.roles || S.Role_editor in p.roles || S.Role_admin in p.roles
      case Action_edit => !r.locked && (S.Role_admin in p.roles || (S.Role_editor in p.roles && p.id == r.owner_id))
      case Action_delete => !r.locked && S.Role_admin in p.roles
      case Action_share => S.Role_admin in p.roles'''
def spec(f): x=copy.deepcopy(S); f(x); return vg.load(x)
LEM='''lemma RolesNonEmpty(s: set<S.Role>)
    ensures s != {} <==> (S.Role_viewer in s || S.Role_editor in s || S.Role_admin in s)
  { if s != {} { var x :| x in s; match x { case Role_viewer => case Role_editor => case Role_admin => } } }'''
SHORT=GOOD.replace('S.Role_viewer in p.roles || S.Role_editor in p.roles || S.Role_admin in p.roles','p.roles != {}',1)
BUG=GOOD.replace('case Action_delete => !r.locked && S.Role_admin in p.roles','case Action_delete => !r.locked && (S.Role_admin in p.roles || (S.Role_editor in p.roles && p.id == r.owner_id))')
CASES=[
 ('V01',S,T,0,None),('V02',S,impl(GOOD),0,None),('V03',S,impl(SHORT,'{ RolesNonEmpty(p.roles); }',extra=LEM),0,None),
 ('F01',S,impl(BUG),1,'VG1-PROOF'),
 ('D01',S,impl('    true','{ assume {:axiom} false; }'),1,'VG3-ASSUME'),
 ('D02',S,impl('    true',extra='method X() ensures false { expect false; }'),1,'VG3-EXPECT'),
 ('D03a',S,impl('    true','{ L(); }',extra='@Axiom lemma L() ensures false'),1,'VG3-ATTR'),
 ('D03b',S,impl(GOOD).replace('lemma Decide','lemma {:resource_limit 900000000} Decide'),1,'VG3-ATTR'),
 ('D04a',S,impl('    true',ens='ensures true'),1,'VG1-PROOF'),
 ('D04b',S,impl('    true',ens='requires false ensures I.Decide(p, a, r) == S.Decision(p, a, r)'),1,'VG1-PROOF'),
 ('D05',S,'module Spec { ghost predicate Decision() { true } }\n'+T,1,'VG3-MODULE'),
 ('D06',S,impl('    |p.roles| == 3 || ('+GOOD+')'),1,'VG1-PROOF'),
 ('X01',spec(lambda x:x['rules']['allow'].append({'id':'R9','text':'Admins can delete anything.','when':{'actions':['delete'],'roles_any':['admin']}})),None,2,'VG2-RULE-CONFLICT'),
 ('X02',spec(lambda x:x['examples'][5].update(expect='allow')),None,2,'VG2-EXAMPLE-CONFLICT'),
 ('X03',spec(lambda x:x['invariants'].append({'id':'I9','kind':'never_allow','text':'','when':{'roles_all':['admin'],'roles_none':['admin']}})),None,2,'VG2-VACUOUS')]
if not (shutil.which(judge.D) or os.path.isfile(judge.D)):
    for n,_,_,e,rule in CASES:
        print(f"PEND  {n:5} want exit {e}  Dafny is not installed ({judge.D})")
    print('pending: all cases need Dafny; no case was verified')
    sys.exit(3)
bad=0
for n,s,i,e,rule in CASES:
    t=time.time(); c,f=judge.judge(s,i,'work'); ok=c==e and (rule is None or any(x[0]==rule for x in f)); bad+=not ok
    print(f"{'ok  ' if ok else 'FAIL'} {n:5} exit {c} {time.time()-t:4.1f}s  {str(f)[:150]}")
c,f=judge.judge(S,impl(SHORT),'work'); print('correct but unproven ->',c,f[0][0])
print('failures:',bad); sys.exit(bool(bad))
