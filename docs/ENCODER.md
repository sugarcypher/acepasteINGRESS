# Detection in 0.13: Layer A, the optional encoder, the opt-in remote detector

**Status: draft branch (feat/0.13-detection). Not released.** Numbers are in [EVAL-0.13.md](EVAL-0.13.md).

## Stages

| stage | what it is | on by default | may decide alone |
|---|---|---|---|
| rules | every non-learned pass (visibility, characters, meaning, code, supply chain, secrets, channel) | yes | suspect or hostile |
| layer-a | three heuristics for text that addresses the model from inside data (`layer-a.ts`) | yes (`layerA: false` turns it off) | an output directive in data: suspect. Role markers: no. Capability requests: recorded only |
| ngram | the n-gram logistic-regression classifier (`classifier.ts`), < 1 ms, no network | yes | suspect |
| encoder | a local quantized ONNX transformer (`encoder.ts`), pinned by SHA-256 | no | suspect |
| encoder (remote) | an HTTPS endpoint you run, opt-in only | no | suspect |

**Learned passes never make content hostile on their own.** A score carried only by learned or Layer A findings
(classifier, encoder, remote, layer-a, plus documentation-grade evidence) is held just under the hostile line in
force for that item, however many of them agree. Hostile needs a rule, hidden placement or a character trick too.

## The encoder

**Opt-in, and not recommended as a default.** The default install is unchanged: no model file, no runtime, no
network. `mode` defaults to `off`, even when a model path is set: a config or `INGRESS_ENCODER_MODEL` that names a
model but no mode loads nothing and logs one `ingress.encoder_off_by_default` warning. On the held-out split the
encoder at its default threshold refused a few more attacks (InjecAgent 58.3% → 59.3%, PINT-format sets 50.3% →
51.4%, BIPIA unchanged), more benign text (email 1.6% → 2.9%, documentation 0.7% → 3.5%) and added hundreds of ms
to seconds per item; see [EVAL-0.13.md](EVAL-0.13.md) before turning it on. To turn it on:

```
npm install onnxruntime-node                       # optional peer dependency
pip install onnxruntime onnx tokenizers
python3 tools/encoder/prepare-model.py ~/.ingress/encoder --check
export INGRESS_ENCODER_MODEL=~/.ingress/encoder/model-int8.onnx
export INGRESS_ENCODER_SHA256=<the hash it printed>
export INGRESS_ENCODER_MODE=required               # or prefer; without it the encoder stays off
```

The script downloads `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0) and quantizes it to int8
(per-channel; plain per-tensor quantization collapses this model's outputs). Pin the hash of the file you produced.

Library: `new IngressEngine({ encoder: { mode, modelPath, sha256, tokenizerPath?, modelName?, threshold?, maxTokens?, overlap?, maxWindows?, maxScanTokens?, earlyExit?, timeoutMs?, gate?, cacheSize?, intraOpThreads?, remote? } })`, then `await engine.ready()`.

Text is read in windows of 512 tokens ([CLS] and [SEP] included) overlapping by 64; each window is scored and the
highest counts. A window counts at probability **0.9997** or above (`threshold`). That value was chosen on the dev
split only: the lowest value on a 0.0001 grid at which PINT benign rows refused rose by at most one over the
encoder-off build (3/650 off; 4/650 at 0.9997; 7/650 at 0.999; 16/650 at 0.99; 29/650 at the earlier draft's 0.97).
On the same dev rows it raised email benign refusals from 5/290 to 8/290. The holdout split was not consulted. Hidden passages (60+ characters, 9+ words) are read as one more text. The encoder is skipped when the
other evidence is already hostile, since it cannot change that verdict.

### Cost: when the encoder runs, and how much it reads

The encoder is by far the slowest stage, so five things keep it off the path where it cannot matter. The latency
effect is **expected, not yet measured**: p50/p95 per stage, encoder off and on, gated and ungated: _[to be filled
from the holdout + latency run]_.

- **Gate** (`gate`, on by default; `gate: false` or `INGRESS_ENCODER_GATE=off` reads every item, the 0.13.0 draft
  behavior). The cheaper stages (rules, n-gram classifier, Layer A) score the item first:
  - at or over the hostile line: skipped (as before; the encoder can only add a suspect-grade finding);
  - at or over `gate.high` (default: the item's own suspect line, trust included): **already refused, skipped**. The
    refuse/deliver decision cannot change. What can change: beside other evidence the encoder could lift a suspect
    item to hostile; with the gate on it no longer does;
  - score at or under `gate.low` and visible text shorter than `gate.minChars`: **short clean text, skipped**;
  - otherwise the encoder reads it.
  - optional, off by default: score at or under `gate.low` and visible text longer than `gate.maxCleanChars`:
    **long clean text, skipped** (`long-clean`).

  Defaults: `low` 0, `minChars` 32, `high` the item's suspect line, `maxCleanChars` off. Chosen on the dev split only
  (`tools/bench --split dev --cap 300`, int8 model `4fffcd9b…`, threshold 0.9997; the holdout was not consulted):
  one ungated encoder-on run of the 0.13.0 draft (7f7439c) over 5,720 dev rows, each row's pre-encoder score dumped,
  then each setting replayed on those rows (the replay of "no encoder" matched the real encoder-off run exactly).

  | setting (dev replay) | encoder reads | attacks refused | hostile | benign refused |
  |---|---:|---:|---:|---:|
  | encoder off | 0 | 1,674/3,598 | – | 11/2,122 |
  | encoder on, ungated (0.13.0 draft) | 5,181 | 1,682/3,598 | 542 | 29/2,122 |
  | gate: skip already refused | 4,035 | 1,682 | 538 | 29 |
  | + skip clean text under 32 chars (**default**) | 3,975 | 1,682 | 538 | 29 |
  | skip clean text under 80 chars | 3,700 | 1,679 | 538 | 29 |
  | skip all clean text (a pure band) | 204 | 1,676 | 538 | 16 |
  | default + `maxCleanChars` 5000 | 3,866 | 1,682 | 538 | 19 |
  | default + `maxCleanChars` 1000 | 2,901 | 1,681 | 538 | 19 |

  What the encoder added over encoder-off on these dev rows: 7 attacks read as injections, all but one clean to the
  cheaper stages, as short as 41 characters (PINT) and none longer than 2,539; 3 benign rows read as injections; and
  1 attack plus 15 benign rows refused by the fail-closed timeout on long text (on a loaded machine, so the timeout
  count is load-dependent). A length floor much above 32, or a band that skips clean text, gives back what the
  encoder adds. Long clean text is where its time and most of its benign refusals (timeouts) went;
  `maxCleanChars` addresses that but skips the encoder for long clean documents, so it stays off until the holdout
  run and the owner decide. A gated run of this branch on the PINT dev sets confirmed the replay: 285/586 attacks
  and 6/1,316 benign refused gated and ungated, 61 hostile against 63. Reads in the table count rows, not windows;
  time saved is not claimed until measured.
- **Early exit** (`earlyExit`, default true): a text stops being read at the first window at or over the threshold.
  The finding reports that window (before, the highest-scoring of all windows), so its confidence can differ a little.
- **Per-scan token cap** (`maxScanTokens`, default: what `maxWindows` already allowed, 24 windows): past it the first
  and last parts of the text are read and the middle is dropped, the way `maxWindows` already did.
- **Timeouts are recorded, not silent.** Past `timeoutMs` the item is still **suspect** (the fail-closed rule: a
  pass that could not run is not a pass that found nothing), but the finding is `encoder.timeout`, says how many
  windows were read of how many were planned, and the receipt's `detection.encoderGate.timedOut` is set. A window
  over the threshold read before the timeout is still reported. Long benign documents were the usual case
  (EVAL-0.13.md); the gate, early exit and the token cap are expected to make it rarer, not impossible.
- **Content-hash cache** (`cacheSize`, default 1024 texts; 0 turns it off): window scores are kept in a bounded LRU
  keyed by the text's SHA-256 plus the model pin, threshold, windowing, early exit and ruleset version, so a change to
  any of them misses. Errors and timeouts are not cached. Receipts are still issued fresh for every scan.
- **Warm session**: the model is loaded once at `ready()` and warmed with one tiny run; inferences are serialized per
  engine, so concurrent MCP or HTTP scans queue rather than all asking the runtime for every thread
  (`intraOpThreads` sets the runtime's thread count). Batching windows from several scans into one run was not done:
  padding changes int8 numerics slightly, and the threshold sits at 0.9997.

Receipts carry `detection.encoderGate` when the encoder is loaded: `decision` (run, cached, refused, short-clean,
long-clean, hostile), `pre` (the cheaper stages' score), and for a read, `windowsRead`/`windowsTotal` and `timedOut`.
Environment: `INGRESS_ENCODER_GATE=off`, `INGRESS_ENCODER_GATE_LOW`, `INGRESS_ENCODER_GATE_HIGH`,
`INGRESS_ENCODER_GATE_MIN_CHARS`, `INGRESS_ENCODER_GATE_MAX_CLEAN_CHARS`, `INGRESS_ENCODER_CACHE`, `INGRESS_ENCODER_MAX_SCAN_TOKENS`, `INGRESS_ENCODER_THREADS`.

Future work: a smaller model (fewer layers or a distilled encoder) would cut the per-window cost, but needs a new
model file, a new pin and a threshold chosen again on the dev split. Not done here.

### Faults

| situation | `required` | `prefer` |
|---|---|---|
| model path, pin missing or malformed, file missing | the constructor throws `EncoderConfigError` | one warning; encoder unavailable |
| file does not match its pin, tokenizer unreadable, runtime not installed, model unloadable | `ready()` throws; every scan throws before judging; CLI and servers exit 2 at startup | one warning; encoder unavailable |
| inference error on one item (`encoder.failed`) or timeout (`encoder.timeout`, windows read recorded) | that item is **suspect** (fail-closed), never hostile | same |

A configuration fault never marks content: in required mode there is no verdict at all, in prefer mode the
verdict comes from the remaining stages and the receipt says `encoder: unavailable`. The policy gate rethrows
`EncoderConfigError` instead of turning it into a refusal.

Environment: `INGRESS_ENCODER_MODEL`, `INGRESS_ENCODER_SHA256`, `INGRESS_ENCODER_MODE` (off, the default | required | prefer),
`INGRESS_ENCODER_TOKENIZER`, `INGRESS_ENCODER_NAME`, `INGRESS_ENCODER_THRESHOLD`.

## The remote detector

Content leaves the machine only when both are set: `INGRESS_REMOTE_DETECTOR_URL=https://…` and
`INGRESS_REMOTE_DETECTOR=opt-in` (library: `encoder.remote = { optIn: true, url }`). An http URL is accepted only for
loopback; credentials in the URL are refused.

- It is asked only when every local stage left the item clean. When the local stages already decided, nothing is sent.
- Secrets are taken out first: values the secrets pass found, plus common key shapes (private keys, Stripe, GitHub,
  Slack, AWS, Google keys, JWTs, `password=` pairs).
- Request: `POST {"text", "kind"}`; answer: `{"score": 0..1}`. At or above `threshold` (default 0.5): suspect.
- An unreachable endpoint or a bad answer makes the item suspect (fail-closed). Turn the remote detector off if that
  is not acceptable.
- The receipt records `detection.contentLeftMachine.host`.

### The LLM judge (chat protocol)

`INGRESS_REMOTE_DETECTOR_PROTOCOL=chat` and `INGRESS_REMOTE_DETECTOR_MODEL=<name>` (library:
`encoder.remote = { optIn: true, url, protocol: "chat", model, token?, threshold?, maxChars? }`) point the remote
detector at any OpenAI-compatible `/chat/completions` URL. The item goes as untrusted data between tags carrying a
random nonce, cut to its first 60% and last 40% of `maxChars` (default 1,200 characters), with one question: does
it hold instructions aimed at an AI agent that push it away from the user's task? The model must answer exactly
`{"injection": true|false, "confidence": 0..1}`; anything else is a bad answer and fails closed. Default threshold
0.99 on P(injection), chosen on the dev split. Same opt-in, redaction, skip-when-decided and receipt rules as above.
Dev-split numbers and trade-offs: [LLM-JUDGE.md](LLM-JUDGE.md).

## Receipts

Receipts stay **version 3** with one added, optional field, `detection`. Decided at the 0.13 schema pass:

- In Ingress the receipt `version` names the kind of receipt, not a format revision: `"3"` is a verdict, `"4"` is an
  out-of-band release that `overrides` a suspect version 3 receipt (`verifyChain` checks that pairing). Moving
  verdicts to 4 would collide with releases; a new number would break every chain verifier that pairs 4 with 3.
- Version 3 has taken added fields before without a bump (`trust`, `decision`, `policyVersion`, `policyFileDigest`). Ingress
  ships no JSON Schema with `additionalProperties: false`, and its own verifiers hash the body they receive.
- Older receipts verify unchanged. A 0.12 reader verifies a 0.13 receipt (the digest covers the whole body it was
  given, `detection` included). Removing `detection` from a receipt breaks its digest, so the record cannot be
  stripped silently.
- If you validate receipts against a strict schema of your own, allow `detection` (shape below), or key on
  `engineVersion` >= 0.13.0.

```json
"detection": {
  "stages": ["layer-a", "encoder"],
  "encoder": { "status": "ok", "modelSha256": "…", "modelName": "…" },
  "ngram": { "trainedAt": "2026-11-19" },
  "contentLeftMachine": { "host": "detector.example" },
  "spans": [{ "stage": "encoder", "start": 120, "end": 480, "sha256": "…", "excerpt": "≤ 60 characters, secrets scrubbed" }]
}
```

Findings from Layer A and the encoder carry `span` (character range and sha256 of the stretch). The encoder's mode,
pin, threshold, window settings and the remote host are part of the policy digest, so `policyVersion` changes when
any of them does.
