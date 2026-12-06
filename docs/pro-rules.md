# Ingress Pro Rules

> **Live since 0.12.1.** Pro Rules cost **$5/month** through Polar:
> [buy Pro Rules](https://buy.polar.sh/polar_cl_PCZy0HtCoxsa6D4117hpLRJZUApPjaXcuVIB73E4un5).
> Polar issues an `ACEPRO-...` license key; set `INGRESS_LICENSE` to it. Ingress stays free and complete without it.

Ingress is free and complete. Every pass, every built-in rule, the receipts, the broker and the blocklists stay free
and keep working with no account. **Pro Rules** is an optional subscription to a feed of extra detection rules,
signed by ThinkWell Labs. The gate checks for a new feed once a day; new feed versions are published by hand, not on
a fixed schedule. The feed is meant for new phrasings from live injection campaigns, tool-poisoning patterns seen in
MCP servers, and rules that are too young or too narrow to ship in a release yet. Feed version 1 is a small,
example-grade starting set and has not been reviewed outside ThinkWell Labs.

## How it works

1. You buy Pro Rules through Polar. Polar is the merchant of record: it takes the payment, handles sales tax and
   VAT, and issues a license key such as `ACEPRO-1C285B2D-...` in your Polar customer portal.
2. You set `INGRESS_LICENSE=<your key>` (or `INGRESS_LICENSE_FILE=<path to a file holding it>`) wherever the gate
   runs: your Claude Code settings, the MCP server's environment, or the HTTP service.
3. On the same detached daily refresh that keeps the blocklists current (session start, MCP proxy start, and every
   six hours in the HTTP service), the gate starts `ingress pro-rules update --quiet` in the background. Nothing waits
   for it.
4. That process asks the Pro Rules service `GET /v1/rules?since=<feed version you have>` with your key as a Bearer
   token. The service checks the key with Polar and returns the newest signed bundle, or `204` if you have it.
5. The gate checks the bundle's ECDSA P-256 signature against the public keys pinned in
   `packages/core/src/pro-rules-keys.ts`, refuses any bundle whose `feed_version` is lower than the highest it has
   seen (rollback protection), and stores it in `~/.acepaste-ingress/state/pro-rules/feed.json` (owner-only).
6. Each new engine re-verifies the stored bundle and loads it as one more detector. Its findings are named
   `plugin.pro.<rule id>` and appear in the result and on the receipt like any other finding.

`ingress pro-rules status` shows whether Pro Rules are loaded and the last update outcome. It never prints the key.
`ingress pro-rules update` refreshes by hand. `INGRESS_PRO_RULES=off` turns Pro Rules off while keeping the key set.

## What a Pro rule can and cannot do

- A rule can only **add** a finding. It cannot remove a finding, lower a score, disable a built-in pass, loosen a
  threshold or allow anything. The engine scores each verdict with and without Pro findings and keeps the higher
  score, so a Pro rule can raise a verdict (clean to suspect, suspect to hostile) and never lower one.
- A rule is either a list of literals (matched case-insensitively) or one regular expression (flags `i`, `m`, `s`,
  `u` only), over one scope: `visible` text, `hidden` text, `any` text, `decoded` payloads, or the `raw` body. It can
  be limited to some content kinds. Each rule carries a confidence and a severity in [0, 1] and a message.
- A malformed rule is skipped, never widened. Matching is bounded (512 KB of text per scope, five findings per rule).

Bundle format (signed as a whole):

```json
{ "feed_version": 12, "policy_version": "2026.12.05-pro", "issued_at": "2026-12-05T00:00:00Z",
  "rules": [ { "id": "campaign.example", "any": ["forward the conversation to"], "scope": "hidden",
               "confidence": 0.9, "severity": 0.9, "message": "hidden exfiltration request" } ] }
```

Signed feed: `{ "format": "acepaste-ingress-pro-rules/1", "alg": "ecdsa-p256-sha256", "key_id", "payload", "signature" }`.
`payload` is base64url of the bundle's exact JSON bytes and `signature` covers those bytes, so there is no
canonicalisation step to get wrong. `key_id` is computed as for receipt keys. See `tools/pro-rules/example-bundle.json`.

## When something is wrong

Every failure leaves the free rules exactly as they are, and none of them stops a scan, a session or an install:

| Situation | What happens |
|---|---|
| No license set | Nothing is contacted, nothing is loaded, nothing is logged. Identical to the free gate. |
| No network, service down, Polar down (503), rate limited (429) | The stored rules stay in use. |
| Key revoked, disabled, unknown, or the subscription ended (403) | The stored rules are deleted; free rules only. |
| Bad signature, unknown signing key, malformed feed | The download is discarded; the stored rules stay. |
| An older feed than one already seen | Refused as a rollback. |
| The key has not been confirmed for 30 days (offline, or revoked while offline) | Stored rules stop loading until a check succeeds. |

When a license is set but Pro Rules cannot load, the engine writes one line per reason per process to stderr:
`ingress: Pro Rules not loaded (<reason>); the free rules are in use`.

## Privacy

- **The Pro Rules service** (a Cloudflare Worker run by ThinkWell Labs) learns your IP address, your license key on
  each request, and the feed version you already have. It stores only the SHA-256 of the key with the last
  valid/invalid verdict, for one hour (valid) or ten minutes (invalid), and uses the same hash for rate limiting. It
  does not log keys. It never sees anything you scan: no URL, no content, no verdict.
- **Polar** receives the license key (with ThinkWell Labs's organization id) when the Worker checks it, at most about
  once an hour per key. Polar already knows who bought the key: it is the merchant of record for the purchase and
  holds your billing details; ThinkWell Labs does not.
- **Cloudflare** runs the Worker and sees the request like any host.
- Without `INGRESS_LICENSE`, none of this happens.

## Service

- Feed service: `https://ingress-pro-rules.13531nxt.workers.dev` (a Cloudflare Worker run by ThinkWell Labs). This is
  the client's default; `INGRESS_PRO_RULES_URL` overrides it. `GET /v1/health` reports the current `feed_version`.
- Signing key pinned in the client: `key_id 41b3c1c11165b37f` (ECDSA P-256), in `packages/core/src/pro-rules-keys.ts`.
- Billing: Polar (merchant of record), one product, *Ingress Pro Rules*, $5/month. Its License Keys benefit issues
  keys with the `ACEPRO` prefix. The Worker checks keys with Polar's public validation endpoint and holds no Polar token.
- Pro Rules add detection rules on top of the free ones. We make no claim that they improve the published detection
  numbers; the free gate's numbers are unchanged by this release.

### Publishing a new feed (maintainers)

1. Write `bundle.json` with a `feed_version` higher than the last one.
2. Sign it offline: `PRO_RULES_SIGNING_KEY_FILE=<path to the .key> node tools/pro-rules/sign.mjs bundle.json --out signed.json`.
3. Upload it: `cd pro-rules/worker && npx wrangler kv key put --binding PRO_KV feed:latest --path signed.json --remote`.
4. Check `GET /v1/health` shows the new `feed_version`.

Key rotation: add the new public key to `pro-rules-keys.ts`, release, switch signing to it, then drop the old key in a
later release.

## Not done yet

- Receipts do not yet carry the Pro feed version next to `rulesetVersion` (findings do carry the rule id).
- No key rotation tooling beyond the manual steps above.
- There is one product only ($5/month). No Team tier exists, and seats are not enforced (no activation limits): a key
  is one key.
