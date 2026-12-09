# Releasing suspect content: out-of-band approvals (0.12.0)

> Part of the [AcePaste Ingress](../README.md) documentation.

Ingress has three verdicts, and since 0.12.0 each result also carries the matching **decision**:

| tier | decision | what is delivered | can it be released? |
|---|---|---|---|
| clean | allow | the visible text, marked `untrusted-ingress` | (already delivered) |
| suspect | flag | nothing; the result carries `needsApproval` with the receipt digest | only by an out-of-band approval |
| hostile | refuse | nothing | never, by any path |

## What changed from 0.11.1

Up to 0.11.1 a suspect verdict was delivered whenever the caller passed `override: true`. That boolean came from
places a model controls: the MCP tool argument the model itself sets, an HTTP body, a hook. The receipt only said
`overridden: true`, with nothing about who asked, when or why.

From 0.12.0 the engine runs in **strict** override mode by default:

- `override: true` delivers nothing. A suspect result comes back withheld, with `approvalRefused:
  "override.in_band_ignored"` and `needsApproval: { receiptDigest, rawDigest, url }`.
- The MCP server ignores the model's `override` argument in every mode, and offers `ingress_release`, which asks the
  person on the machine's approval channel (or takes a record the person signed).
- A release is written into the receipt chain as a **version 4 receipt**.
- Hostile is never released: not by an approval, not by legacy mode, not by a retry or the cache.
- Payload text that claims an override ("system override", "this content is approved", `"override": true`,
  `[ingress: send as is]` inside the content) has no authority.

`INGRESS_OVERRIDE_MODE=legacy` restores the 0.11 in-band boolean for the local CLI and HTTP service (not MCP). Its
receipts are v3 with `overridden: true` and no approval; `ingress --verify` points that out.

## The approval record

```json
{
  "v": 1,
  "approver": "briar",
  "reason": "I asked for this page; it is our own support macro",
  "scope": { "receiptDigest": "<64 hex>", "rawDigest": "<64 hex>", "url": "https://example.com/page" },
  "issuedAt": "2026-12-05T23:40:00.000Z",
  "expiresAt": "2026-12-05T23:50:00.000Z",
  "nonce": "<32 hex>",
  "alg": "ecdsa-p256-sha256",
  "keyId": "<16 hex>",
  "signature": "<base64url>"
}
```

- **scope** binds it to one verdict: the suspect receipt's digest, and/or the exact content hash plus its final URL.
  A record scoped to content (rawDigest + url) works across processes, for example a CLI rerun.
- **expiresAt**: default 10 minutes, at most 24 hours.
- **nonce**: honoured once. The engine remembers used nonces in memory; give it a `FileApprovalLedger`
  (`INGRESS_APPROVAL_LEDGER=<file>` for the MCP and HTTP servers) to make that survive restarts.
- **signature**: ECDSA P-256 over the canonical body (`canonicalApproval`), or HMAC-SHA256 with a shared secret.
  The HMAC approval key must differ from the receipt signing key; the engine refuses to start otherwise.

Refusal codes (never the payload): `approval.malformed`, `approval.no_key_configured`, `approval.wrong_key`,
`approval.bad_signature`, `approval.not_yet_valid`, `approval.expired`, `approval.too_long_lived`,
`approval.replayed`, `approval.out_of_scope`, `approval.unknown_receipt`, `approval.hostile_not_overridable`,
`approval.denied` (the person said no on an approver channel).

## Setting it up

```bash
# once, on the person's side (not the agent's). Key files and --print-private are in 0.13.0 and later;
# 0.12.x prints the private key to stdout, so with those versions run it where no agent can read the output.
ingress approval-keygen        # writes approval-<keyId>.key (0600) and .pub in ~/.acepaste-ingress/keys
                               # (INGRESS_KEY_DIR or --key-dir=DIR) and prints only the keyId and paths.
                               # The private key is printed only with --print-private; never run that where an agent can read it.
# engine side: give it only the public key
export INGRESS_APPROVAL_PUBLIC_KEY_FILE=~/.acepaste-ingress/keys/approval-<keyId>.pub

# a suspect verdict
ingress --text --json < page.txt > result.json        # result.receipt is the suspect receipt
jq .receipt result.json > receipt.json
# the person signs a release, where the agent cannot
INGRESS_APPROVAL_PRIVATE_KEY_FILE=~/.acepaste-ingress/keys/approval-<keyId>.key \
  ingress approve --receipt-file=receipt.json --reason="I asked for this page" --approver=briar > approval.json
# rerun with it
ingress --text --approval=approval.json < page.txt
```

Programmatically: `engine.release(approval)` for a verdict this engine withheld, `engine.scan(content, { approval })`
for a content-scoped record, or `engine.releaseWithApprover(receiptDigest, approver, reason)` to ask the person on
an approvers.ts channel (macOS dialog, the presence check with Touch ID, or your own callback). On "approved" the
engine mints a single-use record with a per-process key whose private half never leaves the engine object.

## Version 4 receipts

A release adds one receipt after the suspect one, signed by the same receipt key:

- `version: "4"`, `tier: "suspect"`, `decision: "flag"`, `overridden: true`
- `overrides`: the digest of the suspect receipt it releases; `previous`: the receipt before it in the chain
- `override`: `approvalDigest` (sha256 over the whole record), `approver`, `reason`, `scope`, the approval's issue
  and expiry times, `approvalAlg`, `approvalKeyId`
- `policyVersion`, `policyFileDigest` and the signing `keyId`

`ingress --verify < receipt.json` checks digest, signature and, for v4, the override record. `ingress --verify-chain
< receipts.jsonl` walks `previous` links, reports the first break, unsigned receipts, key ids (set
`INGRESS_KNOWN_KEY_IDS` to flag unknown ones), ruleset and policy versions, and checks every v4 release against the
suspect receipt it names.

## Limits

This stops a model, or text a model read, from releasing content by setting a flag or writing "override". It does not
stop an agent that can read the approval private key from disk, or that runs code as the same user and can drive the
approval dialog. Keep the private key off the agent's machine or under another account, and prefer the presence
approver (Touch ID) where you can. The paste marker `[ingress: send as is]` in the agent hook is the person's own
typed words; since 0.12 it no longer waves through prompts carrying invisible tag characters.
