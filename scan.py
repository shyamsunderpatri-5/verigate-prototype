"""Pre-scan: token rules for the submitted Impl.dfy."""
import re,sys,glob
TOK=re.compile(r'//[^\n]*|/\*|"(?:\\.|[^"\\])*"|@"(?:[^"]|"")*"|\'(?:\\.|[^\'\\])\'|\{:\s*\w+|@\s*[A-Za-z]\w*|:\||[A-Za-z_][\w\'?]*|\*|\S')
BAN={'assume':'VG3-ASSUME','expect':'VG3-EXPECT','modify':'VG3-MODIFY','print':'VG3-PRINT','include':'VG3-INCLUDE','iterator':'VG3-ITERATOR','class':'VG3-HEAP','trait':'VG3-HEAP','new':'VG3-HEAP','newtype':'VG3-TYPE','type':'VG3-TYPE','witness':'VG3-TYPE','refines':'VG3-REFINE','abstract':'VG3-REFINE','replaceable':'VG3-REFINE','replaces':'VG3-REFINE'}
ALLOW={'{:trigger','{:induction'}
def lex(s):
    i=0
    while i<len(s):
        m=TOK.search(s,i)
        if not m: return
        t=m.group(); i=m.end()
        if t=='/*':
            d=1
            while d and i<len(s):
                if s.startswith('/*',i): d+=1;i+=2
                elif s.startswith('*/',i): d-=1;i+=2
                else: i+=1
            continue
        if t.startswith('//'): continue
        yield t,s.count('\n',0,m.start())+1
def scan(s,allowed_include='contract.dfy'):
    out=[];toks=list(lex(s))
    for k,(t,l) in enumerate(toks):
        if t.startswith('{:') and re.sub(r'\s','',t) not in ALLOW: out.append(('VG3-ATTR',t,l))
        elif re.match(r'@\s*[A-Za-z]',t): out.append(('VG3-ATTR',t,l))
        elif t=='decreases' and k+1<len(toks) and toks[k+1][0]=='*': out.append(('VG3-NONTERM',t,l))
        elif t=='include' and toks[k+1][0]=='"'+allowed_include+'"': pass
        elif t in BAN: out.append((BAN[t],t,l))
    return out
