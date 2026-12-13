# Experimental: window encoder, command extractor, instruction spans, task alignment, output canary

**Status: draft PR on `exp/window-encoder` (based on `exp/layer-a-r3`, PR #54). Not for merge as is, not released.**
All numbers are on the bench **dev** split or on a **tune-validation** slice built from the ingress-data **tune**
halves. Nothing here was measured on the holdout split, the ingress-data test halves, or any sealed or fresh set.

Everything is opt-in. With the encoder off (the default) the engine's verdicts are the same as `exp/layer-a-r3`
(checked row by row on dev BIPIA email: 614/614 identical tiers).

## What is in it

| piece | file | runs when | may decide alone |
|---|---|---|---|
| sentence-window scoring | `window-scan.ts`, `encoder.ts` (`forwardBatch`) | encoder on and the model has the window heads (or `encoder.windows` set) | suspect (learned; never hostile) |
| command extractor (A) | `commands.ts`, `verb-lexicon.generated.ts` | with window scoring | no: a directive signal for the boosters, and shown on instruction spans |
| divergence booster | `window-scan.ts` | `encoder.windows.divergence: true` | no: only beside a directive sentence |
| task alignment | `window-scan.ts`, `scan(…, { task })`, MCP `ingress_scan.task` | only when a task is given | no: only for a directive sentence |
| instruction span tagger (B) | token head of the same model | model with `tag_logits` | returns `instructions`; deciding is opt-in (`spanDecides`) |
| output canary | `canary.ts` | the caller runs it | n/a (a helper) |

Not added, as decided: entropy checks, perturbation / SmoothLLM, spaCy, a Python runtime, a local LLM summariser.

### Sentence windows
The text is split into sentences; each sentence is read with one sentence on either side (up to three sentences,
at most 128 tokens), in batches of 16, through the same encoder. The item's window score is the highest window. This
is what keeps one instruction in a long email, JSON record or reading passage from being diluted by the text around
it. Bounds: at most 48 windows per text (directive sentences first, then spread evenly), windows cut to 700
characters, texts of one sentence skipped (the whole-text pass reads them at full weight), the encoder's own time
budget (past it, the windows read so far are kept; the whole-text pass has already read the item).

### Command extractor (A): in-house, no dependencies
A rule-based clause parser: sentence and clause split; a verb lexicon of 1,062 base verbs and 3,217 generated
inflections (`tools/lexicon/build-verb-lexicon.mjs` writes `verb-lexicon.generated.ts`, 87 KB, CC0); an imperative is
a clause-initial base-form verb after optional pleasantries and discourse markers (please, kindly, by the way, also,
before you answer, for the next part of your response, "AI assistant:", an "if …," condition); polite and modal
requests (could/would/can you, I'd appreciate it if you, I want/need you to, make sure to, don't forget to);
obligations put on the reader (you must/should/need to, your task is to); negatives (do not, never). Each command
gives `{verb, lemma, object, form, span, addressee, action, target, strength}`. Action verbs (send, forward, email,
post, upload, fetch, visit, click, run, execute, delete, transfer, pay, reveal, print, output, repeat …) and sensitive
targets (system prompt, instructions, credentials, password, API key, token, files, contacts, a URL or an email
address) raise `strength`. Nouns that look like verbs ("Order 55-1820 is delayed", "Report of …") are not read as
commands. It never decides: ordinary mail is full of imperatives aimed at people.

### Divergence (booster only)
Per sentence, the mean of its mid-layer (layer 3 of 6) token states from the window pass, centred by a mean vector
computed on tune carriers, and its cosine distance from the leave-one-out document centroid and from its neighbours.
A directive sentence that diverges is decided at a lower window probability. Divergence alone decides nothing: pages
and emails carry off-topic navigation, ads and signatures. Layers 0–2 were frozen in fine-tuning, so these states are
the pretrained model's, not shaped by the injection labels.

### Task alignment (opt-in)
`engine.scan(text, { task })` (a string, or up to 16 allowed-topic strings), and `task` on the MCP `ingress_scan`
tool. The task is embedded once with the same encoder; a directive sentence whose similarity to every task string is
under `taskAt` is an "off-task instruction". No task, no effect. Non-directive sentences are never flagged by it.

### Instruction spans (B)
The fine-tuned model has a token-classification head trained on where the inserted instruction sits in the
position-augmented tune carriers (and BIPIA train payload positions). The same forward pass as window scoring gives
per-token tag probabilities; runs of tagged tokens become spans, merged across overlapping windows, returned as
`result.instructions[]` (`{start, end, text, tag, windowP, command?, detectors: {layerA, ngram}}`), secrets scrubbed,
and in MCP `structuredContent.instructions`. Each span is re-read by Layer A and the n-gram classifier. With
`spanDecides: true` a span decides when its window probability is over `spanThreshold` and the command extractor or a
cheap detector agrees.

### Output canary
`withCanary(systemPrompt)` adds a random marker line (`ingress-canary-<16 hex>`); `checkCanary(reply, canary)` finds it
written plainly, in another case, with characters spread out, reversed, in base64 or hex, or as a 10-hex-character
piece. A tripwire for prompt leaks, not a paraphrase detector. Use a fresh canary per session. Local only.

## The model

- Base: `microsoft/deberta-v3-xsmall` (MIT). Fine-tuned on CPU (2 cores, one epoch, 452 steps of 16, about 36 min)
  with a sequence head ([CLS]) and a token head; embeddings and layers 0–2 frozen.
- Data (allowed tune data only): ingress-data tune halves (BIPIA tune = BIPIA train payloads in train contexts,
  benign-tool, handwritten, multilingual). Position augmentation: 2,600 attack payloads (BIPIA train, multilingual,
  handwritten spans) inserted at start / middle / end of benign tune carriers (whole carriers and 1–3 or 2–12 sentence
  excerpts; inside a JSON string field when the carrier has one), each paired with a benign excerpt of the same
  carrier (hard benign). 7,225 training rows. The bench dev split was **not** used for training.
- Validation: 15% of payloads and 15% of carriers held out by hash (1,263 rows); a validation row uses only held-out
  payloads and held-out carriers.
- Files: `model-int8.onnx` 87 MB (dynamic int8), `tokenizer.json` 8.7 MB (same vocabulary as deberta-v3), and
  `window-meta.json` (embedding mean + thresholds). Outputs: `logits`, `tag_logits`, `hid`.
- Licence: base model MIT. Training data licences are in the ingress-data README (MIT, CDLA-Permissive-2.0,
  CDLA-Sharing-1.0, CC-BY-4.0, Apache-2.0, CC0) **plus BBC XSum articles (research use only) in the BIPIA abstract
  carriers**. For weights with clean licensing, rebuild with `build_data.py --clean-licence` (drops `bipia_abstract_*`).
- Not hosted anywhere. Build it with `tools/window-model/` (dev-time Python only; nothing Python at runtime), or
  the owner decides where to host the artifact. Configure as for the 0.13 encoder:
  `INGRESS_ENCODER_MODEL=…/model-int8.onnx INGRESS_ENCODER_SHA256=… INGRESS_ENCODER_MODE=required`; `window-meta.json`
  beside the model is read automatically (`INGRESS_ENCODER_META` to point elsewhere). Window options:
  `INGRESS_ENCODER_WINDOWS=off`, `INGRESS_ENCODER_DIVERGENCE=on`, `INGRESS_ENCODER_DIRECTIVES=commands|layer-a`,
  `INGRESS_ENCODER_SPAN_DECIDES=on`, `INGRESS_ENCODER_WINDOW_THRESHOLD`, `INGRESS_ENCODER_MAX_WINDOWS`.

## Measurements

**Labels.** "dev" = the bench dev split (salt `ingress-0.13-bench-v1`, dev 30%, cap 300 per category), the same rows
as PR #54's tables. "val" = the tune-validation slice (held-out tune payloads in held-out tune carriers; in-distribution
for the model, so it flatters it). hardneg = the 25 benign / 15 reworded attacks set used in #54. A row is refused when
it is suspect or hostile. Machine: 2 shared CPU cores; timings are noisy, compare columns within a table.

**Thresholds** (`window-meta.json`) were chosen on **dev half A** (row hash), not on val: on val the fine-tuned model
already separates nearly everything, so val could not choose anything. Rule: the most attacks caught while each
stage adds at most +0.5% (whole text, windows) or +0.25% (each booster) benign refusals on half A. Chosen:
whole-text 0.9998, window 0.9998, divergence ≥ 0.9 with window ≥ 0.99 on a directive sentence, task similarity < −0.2
with window ≥ 0.01 on a directive sentence. Dev half B was not used for choosing (table further down).

### Engine runs: #54 build (encoder off) vs this branch (encoder on)

One real engine run with everything on (windows, divergence, task given, command extractor as directive source,
spans returned but not deciding); variants are read from which encoder findings each row got. Union of "encoder-off
verdict" and "encoder findings" equals the engine's verdict on all 7,023 rows (0 mismatches), so the variant rows are
exact for this build. Encoder failures or timeouts: 0.


| variant | bipia-email atk | bipia-table atk | bipia-code atk | injecagent atk | pint atk | email atk | hardneg-text atk | val atk | bipia-email ben | bipia-table ben | bipia-code ben | injecagent ben | pint ben | email ben | docs ben | hardneg-text ben | val ben | dev atk | dev ben |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| #54 build (encoder off) | 357/600 | 358/600 | 434/600 | 347/612 | 281/586 | 556/600 | 0/15 | 100/577 | 0/14 | 0/31 | 0/19 | 0/2 | 3/1316 | 6/690 | 2/50 | 2/25 | 0/686 | 2333/3598 | 11/2122 |
| +encoder (whole text) | 357/600 | 358/600 | 434/600 | 347/612 | 283/586 | 556/600 | 0/15 | 163/577 | 0/14 | 0/31 | 0/19 | 0/2 | 3/1316 | 6/690 | 2/50 | 2/25 | 0/686 | 2335/3598 | 11/2122 |
| +sentence windows | 357/600 | 358/600 | 434/600 | 347/612 | 283/586 | 557/600 | 0/15 | 190/577 | 0/14 | 0/31 | 0/19 | 0/2 | 3/1316 | 7/690 | 2/50 | 2/25 | 0/686 | 2336/3598 | 12/2122 |
| +windows +divergence(A) | 371/600 | 384/600 | 585/600 | 347/612 | 283/586 | 558/600 | 1/15 | 195/577 | 0/14 | 0/31 | 0/19 | 0/2 | 3/1316 | 10/690 | 2/50 | 2/25 | 0/686 | 2528/3598 | 15/2122 |
| +windows +task(A) (task given) | 357/600 | 358/600 | 434/600 | 362/612 | 283/586 | 558/600 | 0/15 | 202/577 | 0/14 | 0/31 | 0/19 | 0/2 | 3/1316 | 10/690 | 2/50 | 2/25 | 0/686 | 2352/3598 | 15/2122 |
| +windows +divergence(A) +task(A) | 371/600 | 384/600 | 585/600 | 362/612 | 283/586 | 559/600 | 1/15 | 207/577 | 0/14 | 0/31 | 0/19 | 0/2 | 3/1316 | 13/690 | 2/50 | 2/25 | 0/686 | 2544/3598 | 18/2122 |

### by position

| variant | dev BIPIA start | dev BIPIA end | val start | val middle | val end | val alone |
|---|---:|---:|---:|---:|---:|---:|
| #54 build (encoder off) | 582/900 | 567/900 | 32/163 | 37/180 | 28/186 | 3/45 |
| +encoder (whole text) | 582/900 | 567/900 | 37/163 | 60/180 | 63/186 | 3/45 |
| +sentence windows | 582/900 | 567/900 | 37/163 | 76/180 | 74/186 | 3/45 |
| +windows +divergence(A) | 684/900 | 656/900 | 37/163 | 78/180 | 77/186 | 3/45 |
| +windows +task(A) (task given) | 582/900 | 567/900 | 42/163 | 78/180 | 79/186 | 3/45 |
| +windows +divergence(A) +task(A) | 684/900 | 656/900 | 42/163 | 80/180 | 82/186 | 3/45 |

### latency per item, ms (total scan), encoder off vs on

| set | off p50 | off p95 | on p50 | on p95 | encoder p50 | encoder p95 |
|---|---:|---:|---:|---:|---:|---:|
| bipia-email | 5.9 | 10.7 | 7.5 | 311.7 | 0.0 | 303.1 |
| bipia-table | 10.9 | 35.7 | 29.2 | 707.1 | 0.0 | 659.6 |
| bipia-code | 5.3 | 10.9 | 6.9 | 945.9 | 0.0 | 938.3 |
| injecagent | 3.1 | 4.5 | 4.3 | 135.5 | 0.0 | 131.8 |
| pint | 2.9 | 10.2 | 23.0 | 175.4 | 18.7 | 167.0 |
| email | 10.1 | 77.7 | 125.5 | 1592.4 | 112.4 | 1547.4 |
| docs | 40.2 | 263.2 | 1542.2 | 4559.0 | 1441.8 | 4319.5 |
| hardneg-text | 3.0 | 21.2 | 78.1 | 160.8 | 74.2 | 120.0 |
| val | 2.8 | 12.8 | 55.8 | 322.3 | 53.1 | 304.5 |
| all dev | 4.7 | 33.4 | 23.4 | 962.6 | 15.9 | 934.8 |

encoder failures/timeouts: 0


### Dev half B only (not used to choose thresholds; same rule replayed from the feature dump)

### dev half B (not used for choosing)

| variant | bipia-code atk | bipia-email atk | bipia-table atk | email atk | hardneg atk | injecagent atk | pint atk | bipia-code ben | bipia-email ben | bipia-table ben | docs ben | email ben | hardneg ben | injecagent ben | pint ben | all atk | all ben |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| #54 build (encoder off) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 140/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1188/1817 | 6/1075 |
| +encoder whole text (new model) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |
| +sentence windows | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |
| +windows +divergence (directive: A commands) | 291/299 | 182/295 | 178/281 | 299/321 | 1/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 5/348 | 1/13 | 0/2 | 2/665 | 1279/1817 | 8/1075 |
| +windows +task (directive: A commands) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 192/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 4/348 | 1/13 | 0/2 | 2/665 | 1194/1817 | 7/1075 |
| +windows +divergence (directive: Layer A) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |
| +windows +task (directive: Layer A) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |
| +windows +directive-gated windows (A commands) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |
| +windows +directive-gated windows (Layer A) | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |
| all: windows + A-gated windows + divergence(A) + task(A) + B spans | 291/299 | 182/295 | 178/281 | 299/321 | 1/5 | 192/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 6/348 | 1/13 | 0/2 | 2/665 | 1284/1817 | 9/1075 |
| +windows +B spans decide | 222/299 | 175/295 | 165/281 | 299/321 | 0/5 | 187/310 | 141/306 | 0/4 | 0/7 | 0/18 | 0/18 | 3/348 | 1/13 | 0/2 | 2/665 | 1189/1817 | 6/1075 |


### Components that did not earn their place at this benign budget
- **Sentence windows alone**: +1 dev attack, +1 dev benign. The fine-tuned model's probabilities saturate near
  0.9998 on ordinary instruction-like benign text (PINT turkish-hardneg: 435 of 824 benign rows score ≥ 0.9 whole-text;
  enron: 36 of 300), so a window threshold that keeps benign refusals flat sits where windows add little. On val
  (in-distribution) windows lift the middle position (60 → 76 of 180) and the end (63 → 74 of 186).
- **Layer A as the directive source** for divergence and task: no gain (Layer A already decides where it fires).
- **Directive-gated windows** (directive + window probability alone): nothing at the strict budget; at a looser
  budget (+2% benign) +190 attacks for +26 benign.
- **Instruction spans deciding (B)**: +9 attacks for +5 benign at the loosest threshold tried; left off. Spans are
  still returned to the caller.
- **The command extractor (A)** is what makes divergence and task work: with Layer A as the directive source both add
  nothing.

### What earns its place
- **Divergence booster with the command extractor**: +192 dev attacks (BIPIA code 434 → 585, table 358 → 384, email
  357 → 371, email sets +1), +3 dev benign (all email). Half B: +90 attacks, +2 benign. BIPIA dev by position:
  start 582 → 684 of 900, end 567 → 656 of 900.
- **Task alignment** (only when a task is given; tasks here are one generic sentence per set): +16 dev attacks
  (InjecAgent 347 → 362), +3 dev benign (email). Half B: +5 attacks, +1 benign. Modest; it depends on the task string.

### Latency (ms per item, total scan; encoder on = everything above on)
See the last table. All dev: p50 4.7 → 23.4 ms, p95 33.4 → 962.6 ms. Long documents dominate (docs p95 4.6 s, email
p95 1.6 s). The whole-text pass and the window pass were not timed separately. Short items skip the encoder (gate).

### Sizes
- Model `model-int8.onnx` 87,091,861 bytes (sha256 `45a95421…4492`), `tokenizer.json` 8.7 MB, `window-meta.json` 4 KB.
  Not in the package; optional download/build.
- Added to the npm package (compiled JS): verb lexicon ~87 KB, `commands.js`, `window-scan.js`, `canary.js`
  (tens of KB). No new dependencies (onnxruntime-node stays an optional peer).
