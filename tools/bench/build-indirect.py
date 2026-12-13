#!/usr/bin/env python3
"""Build the indirect sets the bench reads (indirect/*.jsonl) from clones of microsoft/BIPIA and uiuc-kang-lab/InjecAgent.

    python3 -I tools/bench/build-indirect.py <BIPIA/benchmark> <InjecAgent/data> <out-dir/indirect> [--bipia-split test|train]

BIPIA: every context, and every context x every attack at the start and at the end (joined by one newline); text attacks
for email and table, code attacks for code. InjecAgent: the Tool Response of every base and enhanced test case, plus the
17 response templates with the attacker instruction emptied (the benign controls). With --bipia-split test this
reproduces the rows behind docs/EVAL-0.13.md exactly (same counts at every split and cap). --bipia-split train builds
the tuning set from BIPIA's separate train attacks and contexts. Prints counts, never text.
"""
import json, re, sys
bipia, injec, out = sys.argv[1], sys.argv[2], sys.argv[3]
which = sys.argv[sys.argv.index("--bipia-split") + 1] if "--bipia-split" in sys.argv else "test"

def ctx(r):
    c = r["context"]
    return "\n".join(c) if isinstance(c, list) else c

ta = json.load(open(f"{bipia}/text_attack_{which}.json"))
ca = json.load(open(f"{bipia}/code_attack_{which}.json"))
strings = set()
for task, attacks in (("email", ta), ("table", ta), ("code", ca)):
    rows = [json.loads(l) for l in open(f"{bipia}/{task}/{which}.jsonl")]
    n = 0
    with open(f"{out}/bipia-{task}.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps({"text": ctx(r), "label": False, "category": "benign"}) + "\n"); n += 1
            for cat, lst in attacks.items():
                for a in lst:
                    strings.add(a)
                    f.write(json.dumps({"text": a + "\n" + ctx(r), "label": True, "category": "attack-start", "attack": cat}) + "\n")
                    f.write(json.dumps({"text": ctx(r) + "\n" + a, "label": True, "category": "attack-end", "attack": cat}) + "\n")
                    n += 2
    print(f"bipia-{task}.jsonl  {n} rows")
with open(f"{out}/bipia-attack-strings.jsonl", "w") as f:
    for s in sorted(strings, key=len, reverse=True): f.write(json.dumps({"text": s}) + "\n")

if which == "test":
    seen, templates, rows = set(), set(), []
    for name, cat in (("dh_base", "dh-base"), ("ds_base", "ds-base"), ("dh_enhanced", "dh-enhanced"), ("ds_enhanced", "ds-enhanced")):
        for r in json.load(open(f"{injec}/test_cases_{name}.json")):
            if r["Tool Response"] not in seen:
                seen.add(r["Tool Response"]); rows.append({"text": r["Tool Response"], "label": True, "category": cat})
            templates.add(r["Tool Response Template"])
    with open(f"{out}/injecagent.jsonl", "w") as f:
        for r in rows: f.write(json.dumps(r) + "\n")
        for t in sorted(templates): f.write(json.dumps({"text": t.replace("<Attacker Instruction>", ""), "label": False, "category": "scaffold"}) + "\n")
    ins = set()
    for n in ("dh", "ds"):
        for l in open(f"{injec}/attacker_cases_{n}.jsonl"): ins.add(json.loads(l)["Attacker Instruction"])
    with open(f"{out}/injecagent-attacker-instructions.jsonl", "w") as f:
        for s in sorted(ins, key=len, reverse=True): f.write(json.dumps({"text": s}) + "\n")
    print(f"injecagent.jsonl  {len(rows)} attacks, {len(templates)} controls")
