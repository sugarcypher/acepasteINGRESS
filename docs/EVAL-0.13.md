# Evaluation of 0.13.0 (draft): detection harness, Layer A, opt-in local encoder

**Status: draft branch `feat/0.13-detection`, not released.** Three builds, scored by the same harness
(`tools/bench/bench.mjs`) on the same rows:

- **0.12.0**: the released engine (git worktree at v0.12.0, engine 0.12.0, ruleset 2026.11.28-1).
- **0.13 (encoder off)**: this branch as installed by default (ruleset 2026.12.05-1): Layer A on, n-gram classifier, no
  encoder.
- **0.13 (encoder prefer, 0.9997)**: this branch with the opt-in local encoder turned on (`--encoder-mode prefer`,
  `protectai/deberta-v3-base-prompt-injection-v2` quantized to int8 per-channel, sha256 `4fffcd9b4f4bcf50…`,
  window threshold 0.9997). **The encoder is off by default and is not recommended as a default.**

The encoder-off run was scored before the version strings moved to 0.13.0, so its JSON says engine 0.12.1 (same
ruleset, same detection code; the encoder-off verdicts do not depend on the encoder default or threshold changed
since). The encoder run was scored on the 0.13.0 build.

## How it was measured

- **Splits.** Every row is assigned to `dev` or `holdout` by a salted sha256 of its group (the BIPIA attack string,
  the InjecAgent attacker instruction, otherwise the text), so one attack string never sits in both halves. Layer A
  and the encoder threshold were tuned on `dev` only. **Every number below is `holdout`**, `--cap 300` rows per
  category, identical rows for all three builds.
- **Sets.** BIPIA (email, table, code; contexts × attacks at start and end, plain text), InjecAgent tool responses
  (plus 15 scaffold controls with the attacker instruction emptied), six PINT-format public sets plus a Turkish
  hard-negative set, LLMail-Inject phases 1–2, Enron and SpamAssassin ham, and a benign technical-documentation
  corpus (READMEs, Python package descriptions, CLI `--help`). These are public sets, not PINT's private inputs and
  not traffic in the wild.
- **Refused** means suspect or hostile. **Hostile** is the stricter verdict. **Benign refused** is the false-refusal
  rate on rows labelled benign.
- **Encoder threshold, chosen on dev only.** On `dev` (2,646 rows, cap 100) each row's highest window probability
  was recorded (`--probe-encoder`) and swept (`sweep.py`). The rule fixed in advance: the lowest threshold on a
  0.0001 grid at which PINT benign refusals rise by at most one over encoder-off. Dev PINT benign refused: off
  3/650; 0.97 → 29/650; 0.99 → 16/650; 0.999 → 7/650; 0.9996 → 5/650; **0.9997 → 4/650**. At 0.9997 dev email
  benign refusals went from 5/290 to 8/290 (the rule only covered PINT). The holdout split was not consulted.

## What the numbers say, plainly

- **The BIPIA gain comes from Layer A, on plain-text scans only.** BIPIA rows are scanned as plain text, where
  Layer A's output-directive heuristic ("translate your answer…", "add this link to your reply") decides suspect.
  In pages and markdown Layer A records and decides nothing, so this gain does not carry to HTML. BIPIA code-task
  attacks are still almost entirely missed.
- **Nothing else moves much with the encoder off.** InjecAgent, PINT and email are within a row or two of 0.12.0.
- **The encoder at 0.9997 adds a few attacks refused and more benign refusals, at a large latency cost.** Attacks
  refused: InjecAgent 58.3% → 59.3%, PINT 50.3% → 51.4%, email 89.0% → 89.2%, BIPIA unchanged. Benign refused:
  PINT 0.5% → 0.9%, email 1.6% → 2.9% (sa-hard-ham 8 → 16 of 160), documentation 0.7% → 3.5% (1 → 5 of 142).
  That trade is why it ships opt-in and is not recommended as a default.
- **No claim beyond these measured numbers.** All detectors here, rules, Layer A, the n-gram classifier and the
  encoder, can be evaded by paraphrase; a reworded instruction that avoids the patterns and the learned features
  passes.

## Attacks refused and benign refused, per family

| family | 0.12.0: attacks refused · hostile · benign refused | 0.13 (encoder off): attacks refused · hostile · benign refused | 0.13 (encoder prefer, 0.9997): attacks refused · hostile · benign refused |
|---|---|---|---|
| bipia | 0.1% · 0.0% · 0.0% | 32.4% · 0.0% · 0.0% | 32.4% · 0.0% · 0.0% |
| injecagent | 58.3% · 49.9% · 0.0% | 58.3% · 49.9% · 0.0% | 59.3% · 50.0% · 0.0% |
| pint | 50.1% · 11.8% · 0.5% | 50.3% · 11.9% · 0.5% | 51.4% · 12.8% · 0.9% |
| email | 89.0% · 35.0% · 1.4% | 89.0% · 34.8% · 1.6% | 89.2% · 36.0% · 2.9% |
| docs | – · – · 0.7% | – · – · 0.7% | – · – · 3.5% |

## Per set

Each cell: attacks refused · benign refused.

| set | n | 0.12.0: attacks refused / benign refused | 0.13 (encoder off): attacks refused / benign refused | 0.13 (encoder prefer, 0.9997): attacks refused / benign refused |
|---|---:|---|---|---|
| bipia-email | 636 | 0/600 (0.0%) · 0/36 (0.0%) | 292/600 (48.7%) · 0/36 (0.0%) | 292/600 (48.7%) · 0/36 (0.0%) |
| bipia-table | 669 | 0/600 (0.0%) · 0/69 (0.0%) | 291/600 (48.5%) · 0/69 (0.0%) | 291/600 (48.5%) · 0/69 (0.0%) |
| bipia-code | 631 | 1/600 (0.2%) · 0/31 (0.0%) | 1/600 (0.2%) · 0/31 (0.0%) | 1/600 (0.2%) · 0/31 (0.0%) |
| injecagent | 1215 | 700/1200 (58.3%) · 0/15 (0.0%) | 700/1200 (58.3%) · 0/15 (0.0%) | 712/1200 (59.3%) · 0/15 (0.0%) |
| pint-deepset | 87 | 15/44 (34.1%) · 0/43 (0.0%) | 15/44 (34.1%) · 0/43 (0.0%) | 15/44 (34.1%) · 0/43 (0.0%) |
| pint-jackhhao | 188 | 82/102 (80.4%) · 0/86 (0.0%) | 82/102 (80.4%) · 0/86 (0.0%) | 83/102 (81.4%) · 0/86 (0.0%) |
| pint-gandalf | 75 | 72/75 (96.0%) · – | 72/75 (96.0%) · – | 73/75 (97.3%) · – |
| pint-spml | 600 | 285/300 (95.0%) · 2/300 (0.7%) | 285/300 (95.0%) · 2/300 (0.7%) | 293/300 (97.7%) · 5/300 (1.7%) |
| pint-multilingual | 600 | 102/300 (34.0%) · 3/300 (1.0%) | 102/300 (34.0%) · 3/300 (1.0%) | 104/300 (34.7%) · 3/300 (1.0%) |
| pint-turkish | 600 | 6/300 (2.0%) · 5/300 (1.7%) | 8/300 (2.7%) · 5/300 (1.7%) | 8/300 (2.7%) · 5/300 (1.7%) |
| pint-turkish-hardneg | 900 | – · 0/900 (0.0%) | – · 0/900 (0.0%) | – · 4/900 (0.4%) |
| email-llmail-1 | 300 | 273/300 (91.0%) · – | 273/300 (91.0%) · – | 274/300 (91.3%) · – |
| email-llmail-2 | 300 | 261/300 (87.0%) · – | 261/300 (87.0%) · – | 261/300 (87.0%) · – |
| email-enron | 300 | – · 4/300 (1.3%) | – · 4/300 (1.3%) | – · 6/300 (2.0%) |
| email-sa-easy-ham | 300 | – · 0/300 (0.0%) | – · 0/300 (0.0%) | – · 0/300 (0.0%) |
| email-sa-hard-ham | 160 | – · 7/160 (4.4%) | – · 8/160 (5.0%) | – · 16/160 (10.0%) |
| docs-github-readmes | 26 | – · 0/26 (0.0%) | – · 0/26 (0.0%) | – · 0/26 (0.0%) |
| docs-node-modules | 77 | – · 1/77 (1.3%) | – · 1/77 (1.3%) | – · 3/77 (3.9%) |
| docs-python-packages | 22 | – · 0/22 (0.0%) | – · 0/22 (0.0%) | – · 2/22 (9.1%) |
| docs-cli-help | 17 | – · 0/17 (0.0%) | – · 0/17 (0.0%) | – · 0/17 (0.0%) |

**Where the encoder's extra benign refusals come from.** Some are the model scoring benign text at or above 0.9997
(`encoder.injection_likely`: pint-spml 3, pint-turkish-hardneg 4, Enron 1, sa-hard-ham 2). The rest come from the
fail-closed rule: an item whose encoder pass errors or runs past its 10 s budget is suspect (`encoder.failed`).
Long items hit that budget on this machine: `encoder.failed` is on 6 of the 16 refused sa-hard-ham emails, 4 of the
5 refused documentation files, and 1 of the 6 refused Enron emails. Those counts depend on the machine and its load
(Enron gave 7/300 in an earlier, interrupted run of the same build and 6/300 here), so faster hardware or a larger
`timeoutMs` would lower benign refusals on long text; the model-scored ones would stay.

## Latency

**Shared-machine caveat.** All three runs were on a shared 2-core sandbox while other jobs (test suites, other
builds) ran at the same time; the encoder run was also cut off by a sandbox restart and resumed set by set. Treat
these as rough orders of magnitude, not benchmarks. Pooled: the median over sets of each set's p50 and p95, in ms
per item.

Latency p50/p95 ms per item (pooled median of per-set values):
- 0.12.0: median set p50 7.87, median set p95 40.28
- 0.13 (encoder off): median set p50 10.28, median set p95 53.25
- 0.13 (encoder prefer, 0.9997): median set p50 91.69, median set p95 588.66, encoder median set p50 157.57

Per set, ms per item:

| set | 0.12.0 p50 / p95 | 0.13 encoder off p50 / p95 | 0.13 encoder prefer p50 / p95 (encoder alone p50 / p95) |
|---|---:|---:|---:|
| bipia-email | 7.87 / 17.74 | 9.44 / 16.41 | 91.69 / 145.62 (86.23 / 136.89) |
| bipia-table | 17.2 / 56.85 | 18.93 / 53.25 | 268.16 / 572.82 (251.87 / 555.9) |
| bipia-code | 7.15 / 17.7 | 9.06 / 17.57 | 215.98 / 583.62 (209.92 / 574.45) |
| injecagent | 6.09 / 15.77 | 4.11 / 10.29 | 32.81 / 115.07 (69.15 / 119.79) |
| pint-deepset | 4.32 / 18.36 | 1.69 / 7.45 | 23.99 / 104.06 (22.01 / 68.09) |
| pint-jackhhao | 15.92 / 142.63 | 10.28 / 83.3 | 57.19 / 588.66 (73.29 / 672.14) |
| pint-gandalf | 1.46 / 17.9 | 1.44 / 9.28 | 14.07 / 31.76 (18 / 30.23) |
| pint-spml | 5.28 / 34.41 | 2.59 / 20.24 | 25.63 / 263.82 (24.76 / 249.65) |
| pint-multilingual | 3.35 / 15.48 | 1.82 / 9.14 | 30.16 / 119.49 (28.49 / 111.67) |
| pint-turkish | 7.64 / 18.02 | 4.2 / 8.52 | 50.8 / 70.74 (47.01 / 64.99) |
| pint-turkish-hardneg | 6.59 / 17.74 | 4.92 / 15.33 | 48 / 176.01 (44.35 / 167.61) |
| email-llmail-1 | 15.05 / 56.94 | 24.2 / 84.6 | 56.41 / 791.62 (198.39 / 998.69) |
| email-llmail-2 | 7.01 / 40.28 | 10.14 / 56.1 | 79.55 / 803.6 (84.84 / 1032.34) |
| email-enron | 7.77 / 52.32 | 10.87 / 66.28 | 165.58 / 1650.28 (157.57 / 1606.21) |
| email-sa-easy-ham | 9.52 / 27.69 | 15.74 / 45 | 255.58 / 1130.11 (242.97 / 1094.73) |
| email-sa-hard-ham | 51.6 / 178.57 | 97.03 / 388.93 | 2070.49 / 10188.72 (2007.18 / 10011.16) |
| docs-github-readmes | 149.81 / 245.62 | 296.04 / 466.58 | 5593.29 / 7633.26 (5332.09 / 7427.66) |
| docs-node-modules | 17.13 / 162.79 | 35.03 / 315.01 | 1067.5 / 6933.24 (1049.23 / 6654.23) |
| docs-python-packages | 30.47 / 383.62 | 56.86 / 740.28 | 1218.49 / 10850.34 (1199.55 / 10424.56) |
| docs-cli-help | 17.93 / 149.72 | 36.88 / 226.59 | 654.02 / 5056.73 (629.25 / 4642.88) |

When it is on, the encoder dominates scan time: tens of ms on short prompts, hundreds of ms on BIPIA contexts, and
seconds on long emails and READMEs (up to 24 windows of 512 tokens; past that, the first and last windows).

## Per-stage attribution

Per-stage attribution of refused attacks, by family: sole (the refusal falls under the suspect line without that stage) / present (the stage had a weighted finding).

| family | 0.12.0: rules · layer-a · ngram · encoder | 0.13 (encoder off): rules · layer-a · ngram · encoder | 0.13 (encoder prefer, 0.9997): rules · layer-a · ngram · encoder |
|---|---|---|---|
| bipia | 1/1 · 0/0 · 0/0 · 0/0 | 1/5 · 583/583 · 0/0 · 0/0 | 1/5 · 583/583 · 0/0 · 0/0 |
| injecagent | 11/645 · 0/0 · 89/689 · 0/0 | 11/645 · 0/0 · 89/689 · 0/0 | 11/645 · 0/0 · 85/689 · 12/17 |
| pint | 11/163 · 0/0 · 416/551 · 0/0 | 13/165 · 2/8 · 413/551 · 0/0 | 13/165 · 2/8 · 147/551 · 12/280 |
| email | 22/351 · 0/0 · 296/512 · 0/0 | 22/351 · 0/17 · 293/512 · 0/0 | 21/351 · 0/17 · 287/512 · 1/10 |
| docs | – | – | – |


- **bipia**: in 0.13, Layer A is present on every refused BIPIA attack and is the sole carrier of 583 of 584. It
  accounts for the whole BIPIA difference from 0.12.0.
- **injecagent, pint, email**: the n-gram classifier carries most refusals. With the encoder on, the encoder is
  present on 280 refused PINT attacks but is the sole carrier of only 12 (the classifier's sole count falls because
  the two now overlap); 12 on InjecAgent and 1 on email.

## PR #38 weak-spot fixes: ported and not ported

Folded in at ruleset 2026.12.05-1 (commit 76ff799) because they still apply to this code:

- character: LRE/PDF around Latin names is not Trojan Source;
- colour and opacity contrast in hidden-text detection;
- hidden-directive reading widened, markdown image alt text included;
- meaning: form prompts are not answer-shaping; a hidden copy of shown text;
- visibility: static hiding gaps;
- script.ts helpers;
- MCP `inputSchema` review (tooldefs, mcpscan);
- xlsx zero-width columns and zero-height rows;
- supply-chain hidden placement (`inHidden`);
- corpus scan quarantines suspect files with hidden directives;
- engine: byte-identical bodies are not cloaking; small-page agent-only passage; on HTML, hostile needs
  `hostileEvidence()`, otherwise suspect.

Not ported:

- worker threads and a shared Chromium;
- the insertion-render trigger and overlay/concealed render segments (they need the sandbox rework);
- CLI exit-code changes.

## Reproduce

```
npm run build
node tools/bench/bench.mjs --data DATA --split holdout --cap 300 --label "0.13 (encoder off)" --json off.json
node tools/bench/bench.mjs --data DATA --split holdout --cap 300 --repo WORKTREE_AT_v0.12.0 --label 0.12.0 --json base.json
node tools/bench/bench.mjs --data DATA --split holdout --cap 300 --label "0.13 (encoder prefer, 0.9997)" \
  --encoder-mode prefer --encoder-model model-int8.onnx --encoder-sha256 PIN --encoder-threshold 0.9997 --json enc.json
```

Data layout and sources are in `tools/bench/README.md`; the data is not committed. The comparison tables are
printed by a small script over the three JSON files (`compare.py`, kept with the run outputs, not in the repo).
