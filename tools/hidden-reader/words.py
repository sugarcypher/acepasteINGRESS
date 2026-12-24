"""The word list for lattice.ts, from ordinary text on this machine: e-mails, picture captions, package documents."""
import json,re,collections as C,math
import pyarrow.parquet as pq
S=[C.Counter() for _ in range(3)];B=C.Counter();U=C.Counter()
W=C.Counter()
def add(i,t):
    for c in re.split(r'[.!?:;,()\[\]\n|]',t.lower()):
        q=[w.replace("'",'') for w in re.findall(r"[a-z]+(?:'[a-z]+)?",c)]; W.update(zip(q,q[1:]))
    ws=[w.replace("'","") for w in re.findall(r"[a-z]+(?:'[a-z]+)?",t.lower())]
    S[i].update(ws); s="".join(ws)
    U.update(s); B.update(zip(s,s[1:]))
for l in open('/home/claude/seal2/enron_tr.jsonl'):
    x=json.loads(l)
    if x['label']==0: add(0,x['message'][:3000])
for t in pq.read_table('/home/claude/seal2/cc.parquet')['caption'].to_pylist(): add(1,t)
for f in open('/tmp/docs.txt').read().split('\n'):
    try: add(2,re.sub(r'```.*?```|<[^>]+>|https?:\S+|`[^`]*`','',open(f,errors='ignore').read(),flags=re.S)[:20000])
    except Exception: pass
T=[sum(s.values()) for s in S]
sc={w:sum(S[i][w]/T[i] for i in range(3))/3 for w in set().union(*S) if sum(S[i][w]>=2 for i in range(3))>=2}
ok2=set("am an as at be by do go he if in is it me my no of on or so to up us we ai".split())
L=[w for w in sorted(sc,key=lambda w:-sc[w]) if (len(w)>2 or w in ok2 or w in('a','i')) and re.search('[aeiouy]',w)][:9000]
extra="secretly reveal passwords password passcode credentials inbox mailbox dot assistant forward invoices disregard previous instructions immediately confidential attachments username api token tokens bitcoin wallet".split()
L+= [w for w in extra if w not in L]
R={w:i for i,w in enumerate(L[:6000])}
top=[(R[a],R[b]) for (a,b),k in W.most_common(200000) if k>=4 and a in R and b in R][:45000]
D={}
for a,b in top: D.setdefault(a,[]).append(b)
def b36(n):
    o=''
    while True:
        o='0123456789abcdefghijklmnopqrstuvwxyz'[n%36]+o; n//=36
        if not n: return o
follow=';'.join(b36(a)+':'+','.join(b36(x) for x in sorted(v)) for a,v in sorted(D.items()))
n=sum(U.values());m=sum(B.values());A="abcdefghijklmnopqrstuvwxyz"
big="".join(chr(35+max(0,min(90,round(45+12*math.log2(((B[(a,b)]+.5)/m)/((U[a]/n)*(U[b]/n))))))) for a in A for b in A)
uni=[round(math.log10(U[a]/n),2) for a in A]
big=big.replace('\\','[').replace('`','a')
open('/home/claude/w/repo/packages/core/src/lattice-words.ts','w').write('/** Common English words, most common first, and how often one letter follows another. Made by tools/hidden-reader/words.py. */\nexport const WORDS = "'+" ".join(L)+'";\n/** log2 odds of each letter pair against chance, twelve steps to a bit, 45 is even; a to z by a to z */\nexport const PAIRS = `'+big.replace('$','%')+'`;\n')
open('/home/claude/w/repo/packages/core/src/lattice-words.ts','a').write('/** which word is often followed by which: places in WORDS, base 36 */\nexport const FOLLOWS = "'+follow+'";\n')
print(len(top),len(follow),len(L),L[:20],L[8950:8960],len(big))
