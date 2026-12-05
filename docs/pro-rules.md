# Ingress Pro Rules (DRAFT)

> **Draft.** Nothing here is live: no Polar product exists yet, the Worker is not deployed, and no signing key is
> pinned in the client, so Pro Rules cannot load in any build made from this branch. This page describes the design
> and what the owner needs to do to turn it on.

Ingress is free and complete. Every pass, every built-in rule, the receipts, the broker and the blocklists stay free
and keep working with no account. **Pro Rules** is an optional subscription to a feed of extra detection rules,
signed by ThinkWell Labs, that the gate downloads once a day: new phrasings from live injection campaigns, tool-poisoning
patterns seen in MCP servers, and rules that are too young or too narrow to ship in a release yet.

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

## Owner setup checklist

1. **Polar organization.** Create it at polar.sh (try the sandbox first: sandbox.polar.sh). Copy the organization id
   from Settings, Identifiers.
2. **Products.** Suggested: *Ingress Pro Rules: Individual*, $5/month, and *Ingress Pro Rules: Team*, $25/month
   (same feed; Team is a pricing and licensing tier). Both monthly subscriptions.
3. **License Keys benefit.** Catalog, Benefits, Create Benefit, type License Keys, prefix `ACEPRO`, no expiry (subscription
   keys ignore it anyway), activations off (the Worker does not activate devices). Attach it to both products. Optionally note
   the benefit id for `POLAR_BENEFIT_ID`.
4. **Signing key.** On an offline machine: `node tools/pro-rules/sign.mjs --keygen --out ~/pro-rules-keys`. Keep the
   `.key` file offline and backed up; never commit it (it is in `.gitignore`). Paste the `.pub` PEM into
   `PRO_RULES_PUBLIC_KEYS` in `packages/core/src/pro-rules-keys.ts` and ship that in a release.
5. **Cloudflare KV.** `cd pro-rules/worker && npx wrangler kv namespace create PRO_KV`; put the id in `wrangler.toml`.
6. **Worker vars.** In `wrangler.toml`: `POLAR_ORG_ID`, `POLAR_ENV` (`sandbox` while testing, then `production`),
   and optionally `POLAR_BENEFIT_ID`. The Worker needs no Polar token and no secrets.
7. **First feed.** Write `bundle.json` (start at `feed_version: 1`, raise it every time), sign it:
   `PRO_RULES_SIGNING_KEY_FILE=~/pro-rules-keys/pro-rules-signing.key node tools/pro-rules/sign.mjs bundle.json --out signed.json`,
   upload it: `npx wrangler kv key put --binding PRO_KV feed:latest --path signed.json --remote`.
8. **Deploy.** `npx wrangler deploy`, then route it to `pro-rules.acepaste.xyz` (the client default), or set
   `INGRESS_PRO_RULES_URL` while testing on workers.dev. Check `GET /v1/health`.
9. **Test end to end with a sandbox key**, then switch `POLAR_ENV` to `production` and the org id to the production one.
10. **Docs and copy.** Update the README section below from draft, and the website, when ready to sell.

## Not done in this draft

- Receipts do not yet carry the Pro feed version next to `rulesetVersion` (findings do carry the rule id).
- No key rotation tooling beyond "add the new public key, release, switch signing, drop the old key".
- Team seats are not enforced (no activation limits); a Team key is one key.
