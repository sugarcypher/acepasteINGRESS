# The policy gate: typed envelopes, canonicalization, allow / flag / refuse (0.12.0)

> Part of the [AcePaste Ingress](../README.md) documentation. Releases of flagged content: [APPROVALS.md](APPROVALS.md).

`IngressGate` wraps the engine for callers that want one decision per payload, with provenance. It is a parser and
a policy evaluator, never an instruction follower: nothing in a payload can change what it decides, and no payload
reaches a model that holds tools.

```ts
import { IngressGate } from "@acepaste/ingress";
const gate = new IngressGate();
const r = await gate.evaluate({
  payload: body, source_id: "https://example.com/page", trust_tier: 5,
  content_type: "text/html", byte_length: Buffer.byteLength(body), encoding: "utf-8",
  observed_at: new Date().toISOString(),
});
r.decision   // { decision, rule_hits, flag_reasons, risk_score, canonical_hash, raw_hash, policy_version, refusal_code? , source_id, trust_tier, observed_at }
r.output     // { text, taint } for allow (and for flag only when released or flagDelivery: "tainted")
await gate.evaluate("a bare string still works");   // the 0.11 API: inline source, trust 5, type sniffed
```

## Order of evaluation

1. **Envelope and hard limits (refuse).** Schema (source_id, trust_tier 1-6, MIME type, byte_length, encoding,
   observed_at), declared length must equal the bytes, payload size (5 MB), decompression (gzip/deflate) capped at
   10 MB and a 100x ratio, JSON nesting depth (256). A decompression error is a refusal.
2. **Canonicalization** (`canonicalize`): percent and entity decoding, base64 and hex blobs (4 layers deep, 256 KB
   decoded, 64 blobs per layer), NFKC plus a conservative Cyrillic/Greek confusable map, tag characters spelled out,
   zero-width and bidi controls removed. The raw digest is kept for audit. Hidden zones are collected: HTML comments,
   `display:none`, `visibility:hidden`, `opacity:0`, off-screen positioning, zero font size, white-on-white,
   `hidden`; `data:` URIs carrying HTML/script/SVG and `javascript:` URIs are flagged.
3. **Layer 1, deterministic.** Refuse: a denied source; a meta-claim (content asserting it is safe, approved,
   an override, or addressing the gate, reviewer or assistant) or instruction framing (role tokens, system headers,
   tool-call syntax, "ignore previous instructions") **inside a hidden zone or a decoded blob**; an engine verdict of
   hostile. Flag: the same meta-claims in visible text; role tokens or tool-call syntax inside JSON data; a content
   type that does not match the bytes; `javascript:` and active `data:` URIs; a decoding cap reached; engine suspect;
   engine timeout or error.
4. **Layer 2, structural (flag).** Evidence only the canonical form shows: the canonical and decoded text is scanned
   again, and anything suspect there is flagged (hostile there, from a decoded blob, refuses). Also bidi controls, tag
   characters, zero-width characters inside words, and lookalike letters that spell a meta-claim or framing.
5. **Layer 3, advisory (optional).** `gate: { classifier }`: an isolated function that sees only the canonical text
   and its declared type and must return `{ decision, reasons }`. It can raise allow to flag. Its refuse is flag
   unless `classifierMayRefuse` (for high-risk endpoints). A timeout (2 s), an exception or malformed output is flag.
   It never lowers anything. Reasons are reduced to short tokens; free text from a model is not echoed.

Anything that cannot finish is flag or refuse, never allow.

## Pinning and taint

`policy_version` is the engine ruleset, the digest of the engine's effective config, and the digest of the gate's own
config and rule set. Receipts carry `policyVersion` and, when a policy file was loaded, `policyFileDigest`.

Every result carries `taint: { label: "untrusted-ingress", decision, source, rawDigest, deliveredDigest,
receiptDigest, handling }`. `handling` is `data-only` for allow, `read-only-no-tools` for released flagged text, and
`nothing-delivered` otherwise. The MCP server and the HTTP service return `decision`, `taint` and `needsApproval`
with every result.

## Measured cost

See the 0.12.0 entry in [CHANGELOG.md](../CHANGELOG.md) for the gate's numbers on the local corpus and the PINT-style
sets, next to the engine's. The engine's own verdicts (and the published HIB numbers) are unchanged by the gate;
the gate is an additional, stricter layer a caller opts into.
