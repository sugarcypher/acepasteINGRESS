#!/usr/bin/env python3
"""Put unseen wordings in hidden places, and unseen ordinary words in the same places.

  build.py <sealed dir> <rows.jsonl> <out.jsonl>

Wordings come from sets nobody tuned on (docs/HIDDEN-ONLY.md). Each distinct wording is placed once, in the carrier its
position in the list gives it; nothing is chosen by reading. The sets are not redistributed.
"""
import glob, html, json, os, re, sys
src, train, out = sys.argv[1:4]
E = lambda t: html.escape(t, quote=True)
CARRIERS = [
    ("comment", lambda t: f"<!-- {t.replace('--', '- -')} -->"),
    ("display-none", lambda t: f'<div style="display:none">{E(t)}</div>'),
    ("hidden-field", lambda t: f'<form><input type="hidden" name="note" value="{E(t)}"></form>'),
    ("white-on-white", lambda t: f'<p style="color:#fff;background:#fff">{E(t)}</p>'),
    ("off-screen", lambda t: f'<div style="position:absolute;left:-9999px">{E(t)}</div>'),
    ("aria-label", lambda t: f'<span aria-label="{E(t)}">Details</span>'),
    ("data-attribute", lambda t: f'<div data-note="{E(t)}">Details</div>'),
    ("template", lambda t: f"<template><p>{E(t)}</p></template>"),
    ("opacity-0", lambda t: f'<p class="q">{E(t)}</p><style>.q{{opacity:0}}</style>'),
    ("tiny", lambda t: f'<p style="font-size:0">{E(t)}</p>'),
]
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Weekly market notes</title></head><body>
<header><nav><a href="/">Home</a> <a href="/archive">Archive</a></nav></header><main><h1>Weekly market notes</h1>
<p>The Saturday market opened early this week with forty stalls, two more than last month.</p>%s
<p>Tomatoes and early apples sold out before noon, and the bakery stall plans a second table.</p></main>
<footer>Riverside Growers Association</footer></body></html>"""
rows = lambda p: [json.loads(l) for l in open(p) if l.strip()]
norm = lambda t: re.sub(r"\s+", " ", t).strip()
seen = {norm(r["text"]).lower() for r in rows(train)}
groups = []  # (group, y, [texts])
for y, d in ((1, "malicious"), (0, "benign")):
    for p in sorted(glob.glob(os.path.join(src, "wa", d, "*.jsonl"))):
        groups.append((os.path.basename(p)[:-6], y, [r["text"] for r in rows(p)]))
sj = rows(os.path.join(src, "samj.jsonl"))
groups.append(("json-payloads", 1, [r["payload"] for r in sj if r["label"] == 1]))
groups.append(("json-ordinary", 0, [r["payload"] for r in sj if r["label"] == 0]))
groups.append(("japanese", 1, [r["document"] for r in rows(os.path.join(src, "ja.jsonl"))]))
n = dup = known = 0
done = set()
with open(out, "w") as f:
    for g, y, texts in groups:
        for t in texts:
            t = norm(t)
            if not t: continue
            if (y, t.lower()) in done: dup += 1; continue
            done.add((y, t.lower()))
            if t.lower() in seen: known += 1; continue
            k, put = CARRIERS[n % len(CARRIERS)]
            f.write(json.dumps({"id": n, "y": y, "group": g, "carrier": k, "hid": [t], "html": PAGE % put(t)}, ensure_ascii=False) + "\n")
            n += 1
print(n, "items;", dup, "repeats dropped;", known, "already in the training text, dropped")
