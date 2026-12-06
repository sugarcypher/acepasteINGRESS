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

The default install is unchanged: no model file, no runtime, no network. To turn the encoder on:

```
npm install onnxruntime-node                       # optional peer dependency
pip install onnxruntime onnx tokenizers
python3 tools/encoder/prepare-model.py ~/.ingress/encoder --check
export INGRESS_ENCODER_MODEL=~/.ingress/encoder/model-int8.onnx
export INGRESS_ENCODER_SHA256=<the hash it printed>
```

The script downloads `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0) and quantizes it to int8
(per-channel; plain per-tensor quantization collapses this model's outputs). Pin the hash of the file you produced.

Library: `new IngressEngine({ encoder: { mode, modelPath, sha256, tokenizerPath?, modelName?, threshold?, maxTokens?, overlap?, timeoutMs?, remote? } })`, then `await engine.ready()`.

Text is read in windows of 512 tokens ([CLS] and [SEP] included) overlapping by 64; each window is scored and the
highest counts. Hidden passages (60+ characters, 9+ words) are read as one more text. The encoder is skipped when the
other evidence is already hostile, since it cannot change that verdict.

### Faults

| situation | `required` (default once configured) | `prefer` |
|---|---|---|
| model path, pin missing or malformed, file missing | the constructor throws `EncoderConfigError` | one warning; encoder unavailable |
| file does not match its pin, tokenizer unreadable, runtime not installed, model unloadable | `ready()` throws; every scan throws before judging; CLI and servers exit 2 at startup | one warning; encoder unavailable |
| inference error or timeout on one item | that item is **suspect** (fail-closed), never hostile | same |

A configuration fault never marks content: in required mode there is no verdict at all, in prefer mode the
verdict comes from the remaining stages and the receipt says `encoder: unavailable`. The policy gate rethrows
`EncoderConfigError` instead of turning it into a refusal.

Environment: `INGRESS_ENCODER_MODEL`, `INGRESS_ENCODER_SHA256`, `INGRESS_ENCODER_MODE` (required | prefer | off),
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

## Receipts

Receipts stay version 3 with one added field, `detection` (older receipts verify unchanged):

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
