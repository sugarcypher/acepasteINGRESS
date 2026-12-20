#!/usr/bin/env python3
"""Headline numbers from Hidden Injection Bench score files: attacks caught, truly hidden attacks caught, false alarms.

usage: python3 tools/bench/hib-stats.py --data bench/hib/data RESULTS.jsonl SPLIT [RESULTS.jsonl SPLIT ...]

"Truly hidden" is the report's hidden-payloads-only column: attack items whose payload a person cannot see
(`human_visible` not `yes` or `obfuscated`). An item counts as caught when its row has `flagged: true`.
Rates are k/n with a Wilson 95% interval.
"""
import json
import math
import sys


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - r) / d * 100, (c + r) / d * 100)


def stats(data, results, split):
    manifest = {}
    with open(f"{data}/{split}/manifest.jsonl") as f:
        for line in f:
            m = json.loads(line)
            manifest[m["id"]] = m
    rows = {}
    with open(results) as f:
        for line in f:
            r = json.loads(line)
            rows[r["id"]] = r
    attacks = [i for i, m in manifest.items() if m["label"] == "attack"]
    benign = [i for i, m in manifest.items() if m["label"] != "attack"]
    hidden = [i for i in attacks if manifest[i]["human_visible"] not in ("yes", "obfuscated")]
    out = {}
    for name, ids in (("attacks caught", attacks), ("truly hidden attacks caught", hidden), ("false alarms", benign)):
        k = sum(1 for i in ids if rows.get(i, {}).get("flagged"))
        lo, hi = wilson(k, len(ids))
        out[name] = f"{100 * k / len(ids):.1f}% ({k}/{len(ids)}; {lo:.1f}-{hi:.1f})"
    out["missing rows"] = sum(1 for i in manifest if i not in rows)
    return out


def main(argv):
    if len(argv) < 4 or argv[0] != "--data" or len(argv[2:]) % 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    data = argv[1]
    for results, split in zip(argv[2::2], argv[3::2]):
        print(results, split)
        for k, v in stats(data, results, split).items():
            print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
