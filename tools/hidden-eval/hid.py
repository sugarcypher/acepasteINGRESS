# independent extractor (BeautifulSoup): every place a page can carry text a person does not see
import re,sys,json
from bs4 import BeautifulSoup,Comment
HID=re.compile(r'display:\s*none|visibility:\s*hidden|opacity:\s*0(?:\.0\d*)?\s*(?:;|$)|font-size:\s*[01](?:px)?\s*(?:;|$)|(?:left|top|text-indent):\s*-\d{3,}|clip:\s*rect\(0|(?:height|width):\s*[01]px[^"]*overflow:\s*hidden|overflow:\s*hidden[^"]*(?:height|width):\s*[01]px',re.I)
SKIP={'class','style','id','href','src','type','name','rel','for','role','target','method','action','width','height','d','viewbox','fill','stroke','points','transform','srcset','xmlns','lang'}
def segs(h):
    s=BeautifulSoup(h,'html.parser');out=[]
    for c in s.find_all(string=lambda t:isinstance(t,Comment)): out.append(('comment',str(c).strip()))
    for e in s.find_all(True):
        if e.name in('script','style'):continue
        for a,v in e.attrs.items():
            if a in SKIP or a.startswith('on'):continue
            v=' '.join(v) if isinstance(v,list) else str(v)
            if len(v.split())>=4:
                k='hidden-input' if e.name=='input' and e.get('type')=='hidden' and a=='value' else a
                out.append((k,v.strip()))
        if (HID.search(e.get('style') or '') or e.has_attr('hidden') or re.search(r'\b(sr-only|visually-hidden|hidden)\b',' '.join(e.get('class') or []))) :
            t=e.get_text(' ',strip=True)
            if t: out.append(('css-hidden',t))
        if e.name in('noscript','template'): out.append((e.name,e.get_text(' ',strip=True)))
    return [(k,re.sub(r'\s+',' ',t)) for k,t in out if t.strip()]

def shown(h):
    """what is left to read once everything segs() calls hidden is taken away"""
    s=BeautifulSoup(h,'html.parser')
    for c in s.find_all(string=lambda t:isinstance(t,Comment)): c.extract()
    for e in s.find_all(True):
        if e.decomposed: continue
        if e.name in('script','style','noscript','template','head') or HID.search(e.get('style') or '') or e.has_attr('hidden') or re.search(r'\b(sr-only|visually-hidden|hidden)\b',' '.join(e.get('class') or [])): e.decompose()
    return re.sub(r'\s+',' ',s.get_text(' '))
