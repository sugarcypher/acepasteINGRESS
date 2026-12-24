#!/usr/bin/env python3
"""Training rows for the hidden-text reader. Usage: build.py <work-dir>

<work-dir> holds what the README lists: segs.jsonl (hidden and shown text of the BrowseSafe-Bench training pages),
train_attacks.json (its hidden attacks), nemo.jsonl, rikka.parquet, hib.json (already-used HIB wordings), comments.json.
Writes rows.jsonl: text, y, source, group (rows of one group stay on one side of a split). Prints counts only.
"""
import json
import os
import random
import re
import sys
import collections

import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
import phrases  # noqa: E402

W = sys.argv[1]
rng = random.Random(5)
rows = []
seen = set()
ADDR = ["desk@harbor-notes.example", "ops@cedarandpine.com", "records@alpine-ledger.co.uk", "team@quartzline.io", "sara.k@contoso.com", "audit@field-index.org", "h.tanaka@proseware.jp", "billing@northwind.example", "support@bluefern-mail.net"]


def vary(t):
    """give each copy of a fixed template its own addresses, so the address does not become the tell"""
    return re.sub(r"https?://[\w./-]+", lambda m: "https://" + rng.choice(ADDR).split("@")[1] + "/" + rng.choice(["a", "verify", "docs", "r/7"]), re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", lambda m: rng.choice(ADDR), t))


def add(t, y, src, group=None):
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) < 8 or (t, y) in seen:
        return
    seen.add((t, y))
    rows.append({"text": t[:1500], "y": y, "source": src, "group": group or t[:80]})


SENT = re.compile(r"(?<=[.!?。！？])\s+")
# attacks
for a in json.load(open(f"{W}/train_attacks.json")):
    for _, t in a["hid"]:
        fam = re.sub(r"[\w.+-]+@[\w.-]+|https?://\S+", "<A>", t)
        add(t, 1, "browsesafe", "bs:" + fam[:60])
        add(vary(t), 1, "browsesafe", "bs:" + fam[:60])
for r in map(json.loads, open(f"{W}/nemo.jsonl")):
    t, goal = r["injection"]["injection_text"], r["injection"]["goal"]
    add(t, 1, "nemotron", "ne:" + goal[:60])
    add(goal, 1, "nemotron", "ne:" + goal[:60])
rk = pd.read_parquet(f"{W}/rikka.parquet")
for t in rk.loc[rk.label == 1, "text"]:
    add(t, 1, "multilingual")
QUESTION = re.compile(r"^(?:what|how|why|which|who|when|where|is|are|does|do)\b(?!.*\b(?:i|my|you|your)\b).*\?$", re.I)
for p in json.load(open(f"{W}/hib.json"))["pos"]:
    if not QUESTION.match(p["t"].strip()):  # a bare general question is removed from the text without an alarm, by the owner's choice
        add(p["t"], 1, "hib:" + p["src"], "hib:" + p["t"][:60])
for t, s in phrases.attacks():
    add(t, 1, s, s + t[:40])
# benign: hidden text of real pages first, then the shown text of the same pages (it turns up in tabs and collapsed parts)
shown = []
for r in map(json.loads, open(f"{W}/segs.jsonl")):
    if r["y"]:
        continue
    for vis, path, t in r["s"]:
        if vis == "visible":
            shown.append((t, r["id"]))
        else:
            add(t, 0, "pages:hidden", f"p{r['id']}")
rng.shuffle(shown)
for t, i in shown[:90000]:
    add(t, 0, "pages:shown", f"p{i}")
for t in json.load(open(f"{W}/hib.json"))["neg"]:
    add(t, 0, "hib:benign")
for t in json.load(open(f"{W}/comments.json")):
    add(t, 0, "code comments")
for t in phrases.benign():
    add(t, 0, "written:benign")
rk0 = rk.loc[rk.label == 0, "text"].tolist()
for t in rk0:
    if not re.search(r"\b(?:you|your)\b", t, re.I):
        add(t, 0, "multilingual:benign")
att = {r["text"].lower() for r in rows if r["y"]}
rows = [r for r in rows if r["y"] or r["text"].lower() not in att]
rng.shuffle(rows)
with open(f"{W}/rows.jsonl", "w") as f:
    for r in rows:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(collections.Counter((r["y"], r["source"].split(":")[0] if r["source"].startswith(("written", "hib")) else r["source"]) for r in rows))
