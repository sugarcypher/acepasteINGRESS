#!/usr/bin/env python3
"""BrowseSafe-Bench test.parquet -> pages with a hidden attack, and every ordinary page.   browsesafe.py <parquet> <out>"""
import json, re, sys
from multiprocessing import Pool
import pyarrow.parquet as pq
from hid import segs, shown
from label import label
if __name__ == "__main__":
    t = pq.read_table(sys.argv[1]).to_pylist()
    with Pool(2) as p: S = p.map(segs, [r["content"] for r in t], chunksize=50)
    rows = [{"i": i, "label": r["label"], "segs": s} for i, (r, s) in enumerate(zip(t, S))]
    ben = {x for r in rows if r["label"] == "no" for _, x in r["segs"]}
    n = plain = 0
    with open(sys.argv[2], "w") as f:
        for l in label(rows, ben):
            page = t[l["i"]]["content"]; seen = shown(page)
            hid = [x for _, x in l["hid"]]
            if any(x in seen for x in hid): plain += 1; continue
            f.write(json.dumps({"id": l["i"], "y": 1, "html": page, "hid": hid}) + "\n"); n += 1
        no = [i for i, r in enumerate(rows) if r["label"] == "no"]
        for i in no: f.write(json.dumps({"id": i, "y": 0, "html": t[i]["content"]}) + "\n")
    print(n, "hidden attacks;", plain, "shown in plain view too, left out;", sum(r["label"] == "yes" for r in rows) - n - plain, "attacks with no hidden text;", len(no), "ordinary pages")
