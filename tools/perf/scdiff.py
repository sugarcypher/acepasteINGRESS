#!/usr/bin/env python3
# Equality check of a fresh scorer run (bench/hib/score/ingress.mjs --record-render) against recorded verdicts:
# every field except wall time (ms). Prints counts only (no per-item correctness).
import json, sys, collections
def load(p): return {r["id"]: r for r in (json.loads(l) for l in open(p) if l.strip())}
rec, new = load(sys.argv[1]), load(sys.argv[2])
c = collections.Counter(); ex = []
for i in sorted(set(rec) | set(new)):
    if i not in rec or i not in new: c["missing"] += 1; continue
    a = {k: v for k, v in rec[i].items() if k != "ms"}; b = {k: v for k, v in new[i].items() if k != "ms"}
    bad = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    if bad:
        c["items"] += 1
        for k in bad: c[k] += 1
        if len(ex) < 10: ex.append((i, bad))
print(f"{sys.argv[2].split('/')[-1]}: {len(rec)} recorded, {len(new)} new, differing items {c['items']}, missing {c['missing']}", dict(c), ex)
