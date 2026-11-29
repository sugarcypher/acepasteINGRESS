# Performance harness

Engineering-only checks for speed-ups that must not change any verdict. Results: `docs/HIB-RESULTS-weakspots.md`
("Performance").

| script | what it does |
|---|---|
| `verdicts.mjs` | Records the full verdict of every item (tier, score, every finding with all its fields, passes, delivered-text digest, render calls) on HIB splits through the real entry points and on saved real-page snapshots (sandbox `escalate`). Page items use a per-item seeded random, so scheduling does not pick a different user agent. |
| `vdiff.py a.jsonl b.jsonl` | Item-by-item diff of two `verdicts.mjs` outputs. |
| `scdiff.py recorded.jsonl new.jsonl` | Equality check of a fresh `bench/hib/score/ingress.mjs --record-render` run against recorded verdicts (every field but wall time; counts only). |
| `lat.mjs` | Latency on the snapshots (`IngressEngine.scan`, URL given, cloaking and stylesheets off), N pages in flight; peak and mean RSS of node plus Chromium, sampled on a worker thread. |
| `table.py [dir]` | Latency table from `lat.mjs` outputs. |
| `http-bench.mjs` | `ingress-http` under 1 and 4 concurrent clients, plus a stall test (a small page sent while a 3 MB page is scanned). |
| `cli-bench.mjs` | `ingress corpusscan <dir>` and `ingress filescan <files...>` wall time and RSS; saves the JSON reports for an equality check. |

```
INGRESS_REPO-style builds: a directory with packages/core/dist (and node_modules reachable from it)
node tools/perf/verdicts.mjs --repo <before> --out before.jsonl --snapshots <dir>
node tools/perf/verdicts.mjs --repo <after>  --out after.jsonl  --snapshots <dir>
python3 tools/perf/vdiff.py before.jsonl after.jsonl
node tools/perf/lat.mjs --repo <build> --mode escalate --conc 4 --snapshots <dir> --out lat/<name>-escalate-c4.json
```
