/**
 * Ingress Pro Rules service (DRAFT, not deployed).
 *
 *   GET /v1/health                       { ok, feed_version }
 *   GET /v1/rules?since=<feed_version>   Authorization: Bearer <Polar license key>
 *        200  the latest signed feed (exact bytes, as signed offline)
 *        204  you already have the latest
 *        401  no key, or not shaped like one
 *        403  Polar says the key is not active (unknown, revoked, disabled, expired, or another org's key)
 *        429  too many requests for this key
 *        503  the license check or the feed is unavailable right now: keep what you have
 *
 * What it keeps: SHA-256 of each key with the last verdict, for an hour (valid) or ten minutes (invalid). Never the
 * raw key, never the customer, never anything the client scans. It does not log keys or request bodies.
 *
 * The feed is signed offline (tools/pro-rules/sign.mjs) and uploaded to KV under `feed:latest`. This Worker cannot
 * sign anything: compromising it can at worst withhold or replay an old feed, which clients refuse (rollback).
 *
 * Bindings (wrangler.toml): PRO_KV (KV namespace), RATE_LIMITER (optional Workers rate limiting binding).
 * Vars: POLAR_ORG_ID, POLAR_ENV (sandbox | production), POLAR_BENEFIT_ID (optional, scopes keys to this benefit).
 */

const POLAR_API = { sandbox: "https://sandbox-api.polar.sh", production: "https://api.polar.sh" };
const POLAR_VERSION = "2026-10";
const VALID_TTL = 3600;
const INVALID_TTL = 600;
const KEY_SHAPE = /^[A-Za-z0-9-]{8,128}$/;

const json = (status, body, extra = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });

export async function sha256Hex(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Read feed_version from a signed feed without trusting it (clients verify the signature themselves). */
export function feedVersionOf(text) {
  try {
    const f = JSON.parse(text);
    const b = JSON.parse(atob(f.payload.replace(/-/g, "+").replace(/_/g, "/")));
    return Number.isSafeInteger(b.feed_version) ? b.feed_version : undefined;
  } catch { return undefined; }
}

/**
 * Ask Polar whether the key is active. Uses the public customer-portal endpoint, which needs no access token, so the
 * Worker holds no Polar secret at all. Returns "valid" | "invalid" | "unavailable".
 */
export async function checkWithPolar(key, env, fetchImpl = fetch) {
  const api = POLAR_API[env.POLAR_ENV === "production" ? "production" : "sandbox"];
  const body = { key, organization_id: env.POLAR_ORG_ID };
  if (env.POLAR_BENEFIT_ID) body.benefit_id = env.POLAR_BENEFIT_ID;
  let res;
  try {
    res = await fetchImpl(`${api}/v1/customer-portal/license-keys/validate`, {
      method: "POST",
      headers: { "content-type": "application/json", "polar-version": POLAR_VERSION },
      body: JSON.stringify(body),
    });
  } catch { return "unavailable"; }
  // Polar: 404 = unknown, revoked, disabled or expired key, or a scope mismatch. Treat it as no access, don't retry.
  if (res.status === 404 || res.status === 400 || res.status === 422) return "invalid";
  if (res.status !== 200) return "unavailable";
  let v;
  try { v = await res.json(); } catch { return "unavailable"; }
  // Subscription keys have no expires_at; status is what matters. Belt and braces on top of Polar's own 404.
  if (v?.status !== "granted") return "invalid";
  if (v.expires_at && Date.parse(v.expires_at) <= Date.now()) return "invalid";
  if (env.POLAR_ORG_ID && v.organization_id && v.organization_id !== env.POLAR_ORG_ID) return "invalid";
  return "valid";
}

async function licenseVerdict(key, hash, env, fetchImpl) {
  const cacheKey = `lic:${hash}`;
  const cached = await env.PRO_KV.get(cacheKey);
  if (cached === "valid" || cached === "invalid") return cached;
  const verdict = await checkWithPolar(key, env, fetchImpl);
  if (verdict !== "unavailable") await env.PRO_KV.put(cacheKey, verdict, { expirationTtl: verdict === "valid" ? VALID_TTL : INVALID_TTL });
  return verdict;
}

export async function handle(request, env, fetchImpl = fetch) {
  const url = new URL(request.url);
  if (request.method !== "GET") return json(405, { error: "method not allowed" });

  if (url.pathname === "/v1/health") {
    const feed = await env.PRO_KV.get("feed:latest");
    return json(200, { ok: true, feed_version: feed ? feedVersionOf(feed) ?? null : null });
  }

  if (url.pathname === "/v1/rules") {
    const m = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization") ?? "");
    if (!m || !KEY_SHAPE.test(m[1])) return json(401, { error: "license key required" }, { "www-authenticate": "Bearer" });
    const key = m[1];
    if (!env.POLAR_ORG_ID) return json(503, { error: "service not configured" });

    const hash = await sha256Hex(key);
    if (env.RATE_LIMITER) {
      try {
        const { success } = await env.RATE_LIMITER.limit({ key: hash });
        if (!success) return json(429, { error: "too many requests" }, { "retry-after": "60" });
      } catch { /* a broken limiter must not lock paying users out */ }
    }

    const verdict = await licenseVerdict(key, hash, env, fetchImpl);
    if (verdict === "invalid") return json(403, { error: "license not active" });
    if (verdict === "unavailable") return json(503, { error: "license check unavailable; keep your current rules" }, { "retry-after": "3600" });

    const feed = await env.PRO_KV.get("feed:latest");
    if (!feed) return json(503, { error: "no feed published yet" });
    const latest = feedVersionOf(feed);
    const since = Number.parseInt(url.searchParams.get("since") ?? "0", 10);
    if (latest !== undefined && Number.isFinite(since) && since >= latest) return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
    return new Response(feed, { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }

  return json(404, { error: "not found" });
}

export default { fetch: (request, env) => handle(request, env) };
