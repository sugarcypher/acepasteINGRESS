#!/usr/bin/env python3
# Latency table from lat/*.json. For c1, the -r2 re-runs (worker-thread RSS sampler) are used where present.
import json, os
import sys
D = sys.argv[1] if len(sys.argv) > 1 else "lat"
def get(name, mode, c):
    for f in ([f"{name}-{mode}-c{c}-r2.json"] if c == 1 else []) + [f"{name}-{mode}-c{c}.json"]:
        p = os.path.join(D, f)
        if os.path.exists(p): return json.load(open(p)), f
    return None, None
rows = [("0.11.0", "base"), ("branch before", "before"), ("branch after (pre-final, c061338)", "after"), ("branch after (final)", "final")]
print("| build | mode | in flight | median | p95 | p99 | wall | pages/min | peak RSS (node + Chromium) | mean RSS |")
print("|---|---|---|---|---|---|---|---|---|---|")
for mode in ["escalate", "off"]:
    for c in [1, 4]:
        for label, n in rows:
            r, f = get(n, mode, c)
            if not r: continue
            print(f"| {label} | {mode} | {c} | {r['median']:,} ms | {r['p95']:,} ms | {r['p99']:,} ms | {r['wall_s']} s | {r['pages_per_min']} | {r['peak_rss_tree_mb']:,} MB | {r['mean_rss_tree_mb']:,} MB |  <!-- {f} {r.get('tiers')} {r.get('postPassStats','')} -->")
