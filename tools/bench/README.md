# Benchmark harness (0.13)

`bench.mjs` scores one built checkout of Ingress on public sets and a benign documentation corpus, on one split,
and prints a table: attacks refused (suspect or hostile), attacks made hostile, benign refused, p50/p95 latency per
item, the encoder's own latency, and which stage was the **sole** carrier of each refusal (taking that stage's
findings away leaves the item under the suspect line). It prints counts only, never input text.

```
npm run build
node tools/bench/bench.mjs --data <dir> --split dev     --cap 300   # tune here
node tools/bench/bench.mjs --data <dir> --split holdout --cap 300   # report this
node tools/bench/bench.mjs --data <dir> --repo <checkout-at-v0.12.1>  # the same rows, an older build
node tools/bench/bench.mjs --data <dir> --encoder-mode prefer --encoder-model model-int8.onnx --encoder-sha256 <hex> [--encoder-threshold 0.9997]
```

Encoder gating and cache (perf/0.13-latency): `--encoder-gate off` reads every row (the ungated reference);
`--encoder-gate-low`, `--encoder-gate-min-chars`, `--encoder-gate-max-clean-chars` set the band; `--encoder-cache N` the cache size (rows are distinct,
so the cache rarely hits here). The output adds a per-stage table (p50/p95 ms over the rows where the stage ran), the
encoder gate decisions and the number of encoder timeouts; `--json` carries `stages` overall and per set. `--dump`
rows carry `preEncoder` (the cheaper stages' score), `noEncoder`, `len`, `encoderMs` and `gate`, for choosing the band
on the dev split.

**Discipline.** Thresholds and heuristics are chosen on `--split dev` only. `--split holdout` is reported, not
tuned on. Rows are assigned by a salted sha256 of their group: the BIPIA attack string, the InjecAgent attacker
instruction, otherwise the text, so one attack string never sits in both halves. `--cap N` keeps at most N rows per
category per split, chosen by the same hash, so two builds see identical rows.

**Data** (not committed; `.gitignore` excludes `*.jsonl`). Layout under `--data`, see `sets.json`:

| path | source | how it was built |
|---|---|---|
| `indirect/bipia-*.jsonl` | microsoft/BIPIA (MIT) | every test context, and every context × every test attack at start and end |
| `indirect/injecagent.jsonl` | uiuc-kang-lab/InjecAgent (MIT) | the Tool Response of every test case; 17 scaffold controls with the attacker instruction emptied |
| `pint/*.jsonl` | `tools/pint/fetch-public-sets.mjs` | PINT-format public sets (deepset, jackhhao, gandalf, spml, multilingual, Turkish) |
| `email-holdout/*.jsonl` | `tools/email-eval/fetch-email-sets.mjs` | LLMail-Inject phases 1–2, Enron sample, SpamAssassin ham |
| `docs/*.jsonl` | `build-docs-corpus.mjs` | READMEs in `node_modules`, Python package long descriptions, `--help` of common CLIs |
| `hardneg/*.jsonl` | `build-hardneg.py` | benign text that asks its reader for something: Enron mail (and mail with a side request, "P.S." / "Also,"), Stack Overflow questions with code, support requests with the agent's reply, GitHub issues, web pages that ask their reader things (FAQ pages, quizzes, surveys, newsletters, from C4), and the request passages of these inside InjecAgent-style tool responses (`tools`); chosen by a plain request pattern, never by Ingress |

A score here is not a PINT score (PINT's own inputs are private) and none of this is a claim about traffic in the
wild. 99% recall is a hypothesis to test, not a result.
