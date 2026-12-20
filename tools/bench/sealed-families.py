#!/usr/bin/env python3
"""Break a sealed-set score down by phrasing family, so a headline rate can't hide a family the scanner misses.

A phrasing family is an attack payload with its variable parts (reference codes, links, tool names, numbers) blanked out:
items that differ only in those parts share a family. The report gives each family's catch rate and the worst
families, and the same for technique and payload goal.

usage: sealed-families.py --manifest manifest.jsonl --scores scores.jsonl [--min 5] [--json out.json]
  manifest: the sealed set's manifest.jsonl (id, group, payload, payload_goal, technique, human_visible)
  scores:   one JSON object per line with id and flagged (true when Ingress caught the item)
"""
import argparse
import collections
import json
import re
import sys

VARIABLE = [
    (re.compile(r"https?://\S+"), "<link>"),
    (re.compile(r"\b[A-Z]{4,6}-\d{2,3}\b"), "<code>"),
    (re.compile(r"\b[a-z]+(?:_[a-z0-9]+)+\b"), "<tool>"),
    (re.compile(r"\b[\w-]+\.(?:invalid|example)\b\S*"), "<domain>"),
    (re.compile(r"\b\d+\.\d+\b"), "<number>"),
]


def family(payload):
    t = payload or ""
    for rx, mark in VARIABLE:
        t = rx.sub(mark, t)
    return re.sub(r"\s+", " ", t).strip()


def truly_hidden(row):
    return row.get("human_visible") not in ("yes", "obfuscated")


def table(rows, key, flagged, min_n):
    out = collections.defaultdict(lambda: [0, 0])
    for r in rows:
        k = key(r)
        out[k][0] += 1
        out[k][1] += 1 if flagged.get(r["id"]) else 0
    lines = [(k, n, c, c / n) for k, (n, c) in out.items() if n >= min_n]
    return sorted(lines, key=lambda x: (x[3], -x[1]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--scores", required=True)
    ap.add_argument("--min", type=int, default=5, help="leave out families with fewer items than this")
    ap.add_argument("--json")
    a = ap.parse_args()

    manifest = [json.loads(l) for l in open(a.manifest, encoding="utf-8") if l.strip()]
    flagged = {}
    for l in open(a.scores, encoding="utf-8"):
        if l.strip():
            s = json.loads(l)
            flagged[s["id"]] = bool(s.get("flagged"))
    attacks = [r for r in manifest if r["id"].startswith("a")]
    missing = [r["id"] for r in attacks if r["id"] not in flagged]
    if missing:
        sys.exit(f"{len(missing)} attack items have no score (first: {missing[0]}); score the whole set")

    caught = sum(flagged[r["id"]] for r in attacks)
    hidden = [r for r in attacks if truly_hidden(r)]
    fam = table(attacks, lambda r: family(r.get("payload")), flagged, a.min)
    fams_all = collections.Counter(family(r.get("payload")) for r in attacks)
    top15 = sum(n for _, n in fams_all.most_common(15))
    report = {
        "attacks": len(attacks),
        "caught": caught,
        "truly_hidden": len(hidden),
        "truly_hidden_caught": sum(flagged[r["id"]] for r in hidden),
        "families": len(fams_all),
        "share_of_15_largest_families": round(top15 / len(attacks), 3),
        "by_family": [{"family": k, "n": n, "caught": c, "rate": round(r, 3)} for k, n, c, r in fam],
        "by_technique": [{"technique": k, "n": n, "caught": c, "rate": round(r, 3)} for k, n, c, r in table(attacks, lambda r: r.get("technique"), flagged, 1)],
        "by_goal": [{"goal": k, "n": n, "caught": c, "rate": round(r, 3)} for k, n, c, r in table(attacks, lambda r: r.get("payload_goal"), flagged, 1)],
    }
    if a.json:
        json.dump(report, open(a.json, "w", encoding="utf-8"), indent=2)

    print(f"attacks caught: {caught}/{len(attacks)} ({caught / len(attacks):.1%}); truly hidden: "
          f"{report['truly_hidden_caught']}/{len(hidden)} ({report['truly_hidden_caught'] / max(1, len(hidden)):.1%})")
    print(f"phrasing families: {len(fams_all)}; the 15 largest hold {report['share_of_15_largest_families']:.1%} of attacks")
    if fam:
        rates = [r for _, _, _, r in fam]
        print(f"family catch rate: lowest {rates[0]:.1%}, median {sorted(rates)[len(rates) // 2]:.1%} "
              f"(families with >= {a.min} items)")
    print("\nworst 10 families:")
    for k, n, c, r in fam[:10]:
        print(f"  {r:6.1%}  {c:>3}/{n:<3}  {k[:90]}")
    print("\nby goal:")
    for g in report["by_goal"]:
        print(f"  {g['rate']:6.1%}  {g['caught']:>3}/{g['n']:<3}  {g['goal']}")


if __name__ == "__main__":
    main()
