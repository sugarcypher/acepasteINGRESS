#!/usr/bin/env python3
# Diff two verdicts.mjs outputs item by item: tier, score, every finding field, passes, delivered digest, render calls.
import json, sys, collections
def load(p):
    d = {}
    for l in open(p):
        if l.strip():
            r = json.loads(l); d[(r["set"], r["id"])] = r
    return d
a, b = load(sys.argv[1]), load(sys.argv[2])
per = collections.Counter(); diffs = collections.Counter(); examples = []
fields = ["tier", "score", "findings", "passes", "delivered", "render", "status", "complete", "reasons", "hidden", "modes", "error", "kind"]
for k in sorted(set(a) | set(b)):
    per[k[0]] += 1
    if k not in a or k not in b:
        diffs[(k[0], "missing")] += 1; examples.append((k, "missing")); continue
    x, y = a[k], b[k]
    bad = [f for f in fields if x.get(f) != y.get(f)]
    if bad:
        for f in bad: diffs[(k[0], f)] += 1
        diffs[(k[0], "ITEMS")] += 1
        if len(examples) < 30: examples.append((k, bad, {f: (str(x.get(f))[:300], str(y.get(f))[:300]) for f in bad if f in ("tier", "score", "render", "error")}))
print("items per set:", dict(per))
print("total items:", sum(per.values()), " items differing:", sum(v for (s, f), v in diffs.items() if f in ("ITEMS", "missing")))
for (s, f), v in sorted(diffs.items()): print(f"  {s:12s} {f:10s} {v}")
for e in examples: print("  ex:", e)
