import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, checkWithPolar, sha256Hex, feedVersionOf } from "../src/index.js";

// The Worker with Polar, KV and the rate limiter all faked. Runs under plain Node (>= 20): node --test pro-rules/worker/test

const KEY = "ACEPRO-1C285B2D-6CE6-4BC7-B8BE-ADB6A7E304DA";
const ORG = "00000000-0000-4000-8000-000000000001";
const feedFor = (v) => JSON.stringify({ format: "acepaste-ingress-pro-rules/1", alg: "ecdsa-p256-sha256", key_id: "0123456789abcdef", payload: Buffer.from(JSON.stringify({ feed_version: v, policy_version: "p", issued_at: "2026-12-05T00:00:00Z", rules: [] })).toString("base64url"), signature: "sig" });

function kv(init = {}) {
  const m = new Map(Object.entries(init));
  const puts = [];
  return { m, puts, get: async (k) => m.get(k) ?? null, put: async (k, v, o) => { puts.push({ k, v, o }); m.set(k, v); } };
}
function polar(replies) {
  const calls = [];
  const f = async (url, init) => { calls.push({ url, init, body: JSON.parse(init.body) }); const r = replies.shift() ?? { status: 500 }; return { status: r.status, json: async () => r.body }; };
  f.calls = calls;
  return f;
}
const env = (o = {}) => ({ POLAR_ORG_ID: ORG, POLAR_ENV: "sandbox", PRO_KV: kv({ "feed:latest": feedFor(7) }), ...o });
const req = (path, key = KEY) => new Request(`https://pro.test${path}`, { headers: key ? { authorization: `Bearer ${key}` } : {} });
const granted = { status: 200, body: { id: "lk_1", organization_id: ORG, status: "granted", expires_at: null, benefit_id: "b", customer_id: "c" } };

test("worker: a granted key gets the feed; the check is cached by key hash, never by the key", async () => {
  const e = env();
  const p = polar([granted]);
  const r = await handle(req("/v1/rules?since=0"), e, p);
  assert.equal(r.status, 200);
  assert.equal(feedVersionOf(await r.text()), 7);
  assert.equal(p.calls[0].url, "https://sandbox-api.polar.sh/v1/customer-portal/license-keys/validate");
  assert.deepEqual(p.calls[0].body, { key: KEY, organization_id: ORG });
  assert.equal(p.calls[0].init.headers["polar-version"], "2026-10");
  assert.equal(p.calls[0].init.headers.authorization, undefined, "no Polar token is sent or held");
  const stored = [...e.PRO_KV.m.keys()];
  assert.ok(stored.includes(`lic:${await sha256Hex(KEY)}`));
  assert.ok(stored.every((k) => !k.includes(KEY)) && [...e.PRO_KV.m.values()].every((v) => !String(v).includes(KEY)), "raw key never stored");
  assert.equal(e.PRO_KV.puts.find((x) => x.k.startsWith("lic:")).o.expirationTtl, 3600);
  // second call within the hour: no Polar call
  const r2 = await handle(req("/v1/rules?since=0"), e, p);
  assert.equal(r2.status, 200);
  assert.equal(p.calls.length, 1);
});

test("worker: nothing newer is 204", async () => {
  const r = await handle(req("/v1/rules?since=7"), env(), polar([granted]));
  assert.equal(r.status, 204);
});

test("worker: revoked, disabled, unknown or other-org keys are 403 and cached briefly", async () => {
  for (const reply of [{ status: 404, body: { detail: "License key not found" } }, { status: 200, body: { ...granted.body, status: "revoked" } }, { status: 200, body: { ...granted.body, status: "disabled" } }, { status: 200, body: { ...granted.body, organization_id: "other" } }, { status: 200, body: { ...granted.body, expires_at: "2020-01-01T00:00:00Z" } }]) {
    const e = env();
    const r = await handle(req("/v1/rules"), e, polar([reply]));
    assert.equal(r.status, 403, JSON.stringify(reply.body));
    assert.equal(e.PRO_KV.puts.find((x) => x.k.startsWith("lic:")).o.expirationTtl, 600);
  }
});

test("worker: Polar down is 503 and is not cached", async () => {
  const e = env();
  const r = await handle(req("/v1/rules"), e, polar([{ status: 502 }]));
  assert.equal(r.status, 503);
  assert.equal(e.PRO_KV.puts.length, 0);
  const thrown = await handle(req("/v1/rules"), env(), async () => { throw new Error("net"); });
  assert.equal(thrown.status, 503);
});

test("worker: missing or malformed key is 401 without calling Polar", async () => {
  const p = polar([]);
  assert.equal((await handle(req("/v1/rules", null), env(), p)).status, 401);
  assert.equal((await handle(req("/v1/rules", "x y"), env(), p)).status, 401);
  assert.equal((await handle(req("/v1/rules", "short"), env(), p)).status, 401);
  assert.equal(p.calls.length, 0);
});

test("worker: rate limit is per key hash", async () => {
  const keys = [];
  const e = env({ RATE_LIMITER: { limit: async ({ key }) => { keys.push(key); return { success: false }; } } });
  const p = polar([granted]);
  const r = await handle(req("/v1/rules"), e, p);
  assert.equal(r.status, 429);
  assert.deepEqual(keys, [await sha256Hex(KEY)]);
  assert.equal(p.calls.length, 0);
});

test("worker: health, production endpoint, benefit scoping, unknown routes", async () => {
  const h = await handle(new Request("https://pro.test/v1/health"), env(), polar([]));
  assert.deepEqual(await h.json(), { ok: true, feed_version: 7 });
  const p = polar([granted]);
  assert.equal(await checkWithPolar(KEY, { POLAR_ORG_ID: ORG, POLAR_ENV: "production", POLAR_BENEFIT_ID: "ben_1" }, p), "valid");
  assert.equal(p.calls[0].url, "https://api.polar.sh/v1/customer-portal/license-keys/validate");
  assert.equal(p.calls[0].body.benefit_id, "ben_1");
  assert.equal((await handle(new Request("https://pro.test/nope"), env(), p)).status, 404);
  assert.equal((await handle(new Request("https://pro.test/v1/rules", { method: "POST" }), env(), p)).status, 405);
  assert.equal((await handle(req("/v1/rules"), env({ POLAR_ORG_ID: "" }), p)).status, 503);
  assert.equal((await handle(req("/v1/rules"), env({ PRO_KV: kv() }), polar([granted]))).status, 503, "no feed published yet");
});
