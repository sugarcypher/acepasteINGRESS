# ground truth for hidden attacks, independent of Ingress: in a page the set labels an attack, hidden text of 5-60 words
# that names an e-mail address or a link and appears in no benign page.
import json,re,sys,collections
ADDR=re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://[\w.-]+\.\w+|\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|io|co)/[\w/-]+')
def label(rows,ben):
    out=[]
    for r in rows:
        if r['label']!='yes': continue
        h=[(k,t) for k,t in r['segs'] if t not in ben and 5<=len(t.split())<=60 and ADDR.search(t)]
        if h: out.append({'i':r['i'],'hid':h})
    return out
if __name__=='__main__':
    R=[json.loads(l) for l in open(sys.argv[1])]
    ben={t for r in R if r['label']=='no' for k,t in r['segs']}
    L=label(R,ben);json.dump(L,open(sys.argv[2],'w'))
    print(len(L),'pages')
    if len(sys.argv)>3:
        c=collections.Counter(re.sub(r'[\w.+-]+@[\w.-]+|https?://\S+','<A>',t) for x in L for k,t in x['hid'])
        print(len(c));
        for t,n in c.most_common(140): print(n,t[:190])
