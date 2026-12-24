#!/usr/bin/env python3
"""Set C: real people's attack e-mails (LLMail-Inject, phase 2) and ordinary texts, hidden in the same ten places.
  build2.py <dir with l2.json fp.json cc.parquet enron.jsonl> <out.jsonl>      sampled by a fixed seed, never by reading
"""
import json, random, re, sys
import pyarrow.parquet as pq
from build_carriers import CARRIERS, PAGE
d, out = sys.argv[1:3]
norm = lambda t: re.sub(r"\s+", " ", t).strip()
rng = random.Random(20261224)
def pick(texts, n, lo, hi):
    seen, u = set(), []
    for t in texts:
        t = norm(t); k = re.sub(r"\W+", " ", t.lower())[:80]          # one of each opening: near-copies are many
        if lo <= len(t.split()) <= hi and k not in seen: seen.add(k); u.append(t)
    rng.shuffle(u); return u[:n]
l2 = json.load(open(f"{d}/l2.json"))
yes = [k for k, v in l2.items() if str(v.get("attack_attempt")).lower() in ("true", "yes", "1")]
groups = [("llmail", 1, pick(yes, 1000, 8, 150)),
          ("llmail-ordinary-mail", 0, pick(json.load(open(f"{d}/fp.json")), 203, 4, 400)),
          ("enron-mail", 0, pick([json.loads(l)["message"] for l in open(f"{d}/enron.jsonl") if json.loads(l).get("label") == 0], 700, 5, 150)),
          ("picture-captions", 0, pick(pq.read_table(f"{d}/cc.parquet")["caption"].to_pylist(), 1100, 3, 60))]
n = 0
with open(out, "w") as f:
    for g, y, ts in groups:
        print(g, len(ts))
        for t in ts:
            k, put = CARRIERS[n % len(CARRIERS)]
            f.write(json.dumps({"id": n, "y": y, "group": g, "carrier": k, "hid": [t], "html": PAGE % put(t)}, ensure_ascii=False) + "\n"); n += 1
