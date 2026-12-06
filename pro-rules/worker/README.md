# Ingress Pro Rules Worker

Serves the signed Pro Rules feed to holders of an active Polar license key. Deployed at https://ingress-pro-rules.13531nxt.workers.dev. See
[docs/pro-rules.md](../../docs/pro-rules.md) for the design, privacy notes and how to publish a feed.

```
npm test                  # node --test, Polar/KV/rate limiter faked; no wrangler needed
npx wrangler dev          # local
npx wrangler kv key put --binding PRO_KV feed:latest --path ../../signed-feed.json --remote   # publish a feed
npx wrangler deploy
```

The Worker holds no Polar token and no signing key. It calls Polar's public
`POST /v1/customer-portal/license-keys/validate` with `{ key, organization_id[, benefit_id] }`, caches the verdict
under `lic:<sha256(key)>` (1 h valid, 10 min invalid), and returns the feed bytes exactly as signed offline.
