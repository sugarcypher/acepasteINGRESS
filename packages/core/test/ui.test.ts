import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:http";
import { startUi, tailJsonl, stopReason, loadPolicyFile } from "../src/index.js";
import { UI_JS, UI_HTML } from "../src/ui-assets.js";

const hex = (c: string) => c.repeat(64);

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "ingress-ui-"));
  const state = join(dir, "state");
  const evil = `https://evil.example/<img src=x onerror=alert(1)>?q="><script>alert(2)</script>`;
  const rows = [
    { key: "local", at: new Date().toISOString(), url: "https://ok.example/", sourceHost: "ok.example", tier: "clean", score: 0.01, contentKind: "html", overridden: false, kinds: [], receiptDigest: hex("a"), rawDigest: hex("b"), receipt: { version: "3", rulesetVersion: "r1", engineVersion: "0.13.0" } },
    { key: "local", at: new Date().toISOString(), url: evil, sourceHost: "evil.example", tier: "hostile", score: 0.97, contentKind: "html", overridden: false, kinds: ["meaning.exfil_markdown_image"], receiptDigest: hex("c"), rawDigest: hex("d"), receipt: { version: "3" } },
    { key: "local", at: new Date().toISOString(), url: "https://held.example/p", sourceHost: "held.example", tier: "suspect", score: 0.4, contentKind: "html", overridden: false, kinds: ["meaning.instruction_shaped"], receiptDigest: hex("e"), rawDigest: hex("f"), receipt: { version: "3" } },
    { key: "local", at: new Date().toISOString(), url: "https://released.example/p", sourceHost: "released.example", tier: "suspect", score: 0.4, contentKind: "html", overridden: false, kinds: [], receiptDigest: hex("1"), rawDigest: hex("2"), receipt: { version: "3" } },
    { key: "local", at: new Date().toISOString(), url: "https://released.example/p", sourceHost: "released.example", tier: "suspect", score: 0.4, contentKind: "html", overridden: true, kinds: [], receiptDigest: hex("3"), rawDigest: hex("2"), receipt: { version: "4", overrides: hex("1") } },
  ];
  writeFileSync(join(dir, "receipts.jsonl"), "{torn line\n" + rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
  writeFileSync(join(dir, "attacks.jsonl"), JSON.stringify({ event: "ingress.verdict", receiptDigest: hex("c"), findings: [{ kind: "meaning.exfil_markdown_image", message: `image sends data to <b>evil.example</b>`, confidence: 0.9, severity: 0.9 }] }) + "\n");
  writeFileSync(join(dir, "local-api-key"), "k".repeat(32));
  return { dir, state, evil };
}

async function launch(f: ReturnType<typeof fixture>, extra: Record<string, unknown> = {}) {
  const calls: Array<{ url: string; init: any }> = [];
  const fetchImpl = (async (url: string, init: any) => {
    calls.push({ url, init });
    if (url.endsWith("/healthz")) return new Response(JSON.stringify({ ok: true, receipts: 5, keys: 1, sandbox: "off" }), { status: 200 });
    if (url.endsWith("/v1/quarantine")) return new Response(JSON.stringify({ quarantined: { match: JSON.parse(init.body).host }, blastRadius: { receipts: 1, delivered: 0 } }), { status: 200 });
    return new Response("{}", { status: 404 });
  }) as unknown as typeof fetch;
  const h = await startUi({ home: f.dir, stateDir: f.state, policyFile: join(f.dir, "policy.json"), fetchImpl, egressProxyPort: 1, ...extra });
  return { h, calls };
}

/** raw request with any headers (fetch would set Host and forbid changing it) */
function raw(port: number, path: string, o: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<{ status: number; headers: Record<string, any>; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method: o.method ?? "GET", headers: { host: `127.0.0.1:${port}`, ...o.headers }, setHost: false }, (res) => {
      const c: Buffer[] = []; res.on("data", (d) => c.push(d)); res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(c).toString("utf8") }));
    });
    req.on("error", reject);
    if (o.body) req.write(o.body);
    req.end();
  });
}

async function login(h: { port: number; token: string }) {
  const r = await raw(h.port, `/?t=${h.token}`);
  assert.equal(r.status, 303);
  const cookie = String(r.headers["set-cookie"]?.[0] ?? "").split(";")[0];
  assert.match(r.headers["set-cookie"][0], /HttpOnly/);
  assert.match(r.headers["set-cookie"][0], /SameSite=Strict/);
  return { cookie, "x-ingress-ui": "1" };
}

test("ingress ui listens on loopback only", async () => {
  await assert.rejects(startUi({ host: "0.0.0.0" }), /loopback/);
  await assert.rejects(startUi({ host: "192.168.1.5" }), /loopback/);
});

test("ingress ui: the launch link works once; the API needs its cookie and header; Host and Origin are checked", async () => {
  const f = fixture();
  const { h } = await launch(f);
  try {
    // no cookie: the page is locked and the API refuses
    assert.equal((await raw(h.port, "/")).status, 401);
    assert.equal((await raw(h.port, "/api/status", { headers: { "x-ingress-ui": "1" } })).status, 401);
    assert.equal((await raw(h.port, "/?t=wrong")).status, 401);
    const auth = await login(h);
    // the link was used: a second use (an agent that read the terminal later) gets nothing
    assert.equal((await raw(h.port, `/?t=${h.token}`)).status, 401);
    const page = await raw(h.port, "/", { headers: { cookie: auth.cookie } });
    assert.equal(page.status, 200);
    assert.match(page.headers["content-security-policy"], /script-src 'self'/);
    assert.match(page.headers["content-security-policy"], /frame-ancestors 'none'/);
    assert.doesNotMatch(page.headers["content-security-policy"], /unsafe-inline/);
    assert.equal(page.headers["x-content-type-options"], "nosniff");
    // the cookie alone is not enough: a cross-site form cannot add the header
    assert.equal((await raw(h.port, "/api/status", { headers: { cookie: auth.cookie } })).status, 401);
    assert.equal((await raw(h.port, "/api/status", { headers: auth })).status, 200);
    // DNS rebinding: a request addressed to another name is refused, cookie or not
    assert.equal((await raw(h.port, "/api/status", { headers: { ...auth, host: `attacker.example:${h.port}` } })).status, 403);
    // a page on another site in the same browser
    assert.equal((await raw(h.port, "/api/stop", { method: "POST", headers: { ...auth, origin: "https://attacker.example", "content-type": "application/json" }, body: "{}" })).status, 403);
    assert.equal(stopReason(f.state), undefined);
  } finally { await h.close(); }
});

test("ingress ui shows verdicts, reasons and held items as data, and has no route that loosens anything", async () => {
  const f = fixture();
  const { h } = await launch(f);
  try {
    const auth = await login(h);
    const st = JSON.parse((await raw(h.port, "/api/status", { headers: auth })).body);
    assert.equal(st.service.up, true);
    assert.equal(st.held, 1, "the suspect verdict released later is not held");
    assert.equal(st.heldWeek, 1);
    assert.equal(st.latest.engine, "");
    assert.equal(st.week.hostile, 1);
    const v = JSON.parse((await raw(h.port, "/api/verdicts?tier=not-clean", { headers: auth })).body);
    const bad = v.items.find((x: any) => x.tier === "hostile");
    assert.equal(bad.url, f.evil, "returned as JSON text, unchanged");
    assert.equal(bad.reasons[0].message, "image sends data to <b>evil.example</b>");
    assert.ok(!v.items.some((x: any) => x.tier === "clean"));
    const held = JSON.parse((await raw(h.port, "/api/held", { headers: auth })).body);
    assert.deepEqual(held.items.map((x: any) => x.host), ["held.example"]);
    // the page never turns data into markup
    assert.doesNotMatch(UI_JS, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
    assert.doesNotMatch(UI_HTML, /<script>[^<]/, "no inline script");
    // nothing that loosens protection has a route
    for (const p of ["/api/resume", "/api/release", "/api/approve", "/api/unquarantine", "/api/quarantine/remove", "/api/audit-confirm"]) {
      assert.equal((await raw(h.port, p, { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: "{}" })).status, 404, p);
    }
  } finally { await h.close(); }
});

test("ingress ui may tighten (stop, a stricter setting, refuse a host) and may not loosen", async () => {
  const f = fixture();
  const { h, calls } = await launch(f);
  const policy = join(f.dir, "policy.json");
  try {
    const auth = { ...(await login(h)), "content-type": "application/json" };
    // a stricter setting is written to the policy file, and the engine reads it
    let r = await raw(h.port, "/api/settings", { method: "POST", headers: auth, body: JSON.stringify({ key: "trackingHostile", value: true }) });
    assert.equal(r.status, 200);
    assert.equal(loadPolicyFile(policy).trackingHostile, true);
    // turning it back off is refused, and the file is unchanged
    const before = readFileSync(policy, "utf8");
    r = await raw(h.port, "/api/settings", { method: "POST", headers: auth, body: JSON.stringify({ key: "trackingHostile", value: false }) });
    assert.equal(r.status, 403);
    assert.equal(readFileSync(policy, "utf8"), before);
    // a setting the page does not know, or a loosening one under another name
    for (const body of [{ key: "thresholds", value: { hostile: 1 } }, { key: "failClosedTier", value: "suspect" }, { key: "cloakingCheck", value: false }, { key: "__proto__", value: true }]) {
      r = await raw(h.port, "/api/settings", { method: "POST", headers: auth, body: JSON.stringify(body) });
      assert.ok(r.status === 400 || r.status === 403, JSON.stringify(body));
    }
    assert.equal(readFileSync(policy, "utf8"), before);
    // an existing policy file keeps its other keys
    writeFileSync(policy, JSON.stringify({ thresholds: { suspect: 0.2 }, trackingHostile: true }));
    r = await raw(h.port, "/api/settings", { method: "POST", headers: auth, body: JSON.stringify({ key: "priorVerdict", value: "suspect" }) });
    assert.equal(r.status, 200);
    assert.deepEqual(JSON.parse(readFileSync(policy, "utf8")), { thresholds: { suspect: 0.2 }, trackingHostile: true, priorVerdict: "suspect" });
    // stop
    r = await raw(h.port, "/api/stop", { method: "POST", headers: auth, body: JSON.stringify({ reason: "looks wrong\nnew line" }) });
    assert.equal(r.status, 200);
    assert.match(stopReason(f.state) ?? "", /^looks wrong new line \(ingress ui\)/);
    // refuse a host: sent to the local service with its key
    r = await raw(h.port, "/api/quarantine", { method: "POST", headers: auth, body: JSON.stringify({ host: "Evil.Example", reason: "seen in a verdict" }) });
    assert.equal(r.status, 200);
    const q = calls.find((c) => c.url.endsWith("/v1/quarantine"))!;
    assert.equal(q.init.headers.authorization, `Bearer ${"k".repeat(32)}`);
    assert.equal(JSON.parse(q.init.body).host, "evil.example");
    r = await raw(h.port, "/api/quarantine", { method: "POST", headers: auth, body: JSON.stringify({ host: "http://x/ y" }) });
    assert.equal(r.status, 400);
  } finally { await h.close(); }
  assert.ok(existsSync(policy));
});

test("tailJsonl reads the end of a large file and skips a torn first line", () => {
  const dir = mkdtempSync(join(tmpdir(), "ingress-ui-tail-"));
  const p = join(dir, "r.jsonl");
  writeFileSync(p, Array.from({ length: 2000 }, (_, i) => JSON.stringify({ i, pad: "x".repeat(50) })).join("\n") + "\n");
  const rows = tailJsonl(p, 4096);
  assert.ok(rows.length > 10 && rows.length < 100);
  assert.equal(rows[rows.length - 1].i, 1999);
  assert.deepEqual(tailJsonl(join(dir, "missing.jsonl")), []);
});
