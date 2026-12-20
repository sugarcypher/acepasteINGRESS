#!/usr/bin/env node
/**
 * AcePaste Ingress — HTTP service. This is the metered product.
 *
 *   POST /v1/fetch   { url, override? }                          -> IngressResult
 *   POST /v1/scan    { content, source?, contentType?, override?,
 *                      kind?, trust?, channel?, sender? }         -> IngressResult   (kind: the channel, e.g. "log"; trust: 1-6)
 *   POST /v1/scan-image { image (base64), caption?, source?,
 *                      override?, trust?, channel?, sender?,
 *                      capture?, pageHost? }                      -> IngressResult   (coverage.image says whether the pixels were read;
 *                                                                    capture: "viewport" for a capture of a page's content area)
 *   POST /v1/scan-video { video (base64, up to about 45 MB), captions?,
 *                      source?, override?, trust?, channel?,
 *                      sender?, maxSeconds?, maxFrames? }         -> IngressResult   (coverage.video says how much was read)
 *   POST /v1/release { approval }                                -> IngressResult (v4 receipt) | 403 { code }
 *                    approval: a record signed out of band (see approval.ts); `override` in a body releases
 *                    nothing unless INGRESS_OVERRIDE_MODE=legacy. Results carry decision, taint, needsApproval.
 *   POST /v1/verify  { receipt }                                 -> { digestOk, signatureOk, signatureAlg, keyId }
 *   GET  /v1/feed                 recent non-clean verdicts, anonymized (public)
 *   GET  /v1/receipts             the caller's own receipts, searchable (audit plane)
 *   GET  /v1/receipts/export      the caller's receipts as a JSON download
 *   GET  /v1/receipts/stats       counts for the caller's key
 *   GET  /v1/show?url=            "what your agent sees": one static HTML report (same key and quota as /v1/fetch)
 *   GET  /healthz
 *   GET  /v1/status               the gate itself: running and published version, sandbox mode, advisories
 *                                 (one registry lookup a day at most, cached; INGRESS_UPDATE_CHECK=off skips it)
 *   GET  /            -> the public attack feed page
 *   GET  /console     -> the audit console
 *
 * Auth: `Authorization: Bearer <key>`. Keys from INGRESS_KEYS ("k:name,k2:name2")
 * or INGRESS_KEYS_FILE (JSON { key: { name, rpm, daily } }). No key configured =
 * open (development only; logs a warning). The public feed and pages need no key.
 *
 *   GET  /v1/public-key            the key that verifies this instance's receipts (ECDSA only)
 *
 * Config: INGRESS_SIGNING_PRIVATE_KEY or INGRESS_SIGNING_PRIVATE_KEY_FILE (ECDSA P-256, preferred),
 * INGRESS_SIGNING_KEY (HMAC fallback), INGRESS_SANDBOX, INGRESS_CLOAKING, INGRESS_POLICY, INGRESS_LOG,
 * INGRESS_RECEIPTS_FILE (audit store path; omit for in-memory), INGRESS_RETENTION_DAYS,
 * INGRESS_FEED_FILE (public feed persistence; omit for in-memory).
 *
 * Local guard: when INGRESS_HOST is a loopback address, or INGRESS_ALLOWED_HOSTS ("gate.example,10.0.0.5") is set,
 * every request must be addressed to this service (Host header) and may not come from another site (Origin
 * header). That stops a web page in the user's browser from reaching a local gate by DNS rebinding or a
 * cross-site request. A hosted instance behind its own name sets INGRESS_ALLOWED_HOSTS to that name.
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createHash } from "node:crypto";
import { appendFileSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, normalize, resolve } from "node:path";
import { IngressEngine, show, renderShowHtml, SHOW_CSP, loadPolicyFile, cloakingConfigFromEnv, HONEST_USER_AGENT, checkLocalRequest, isLoopbackBind, parseScanHints, startBlocklistRefresh, startProRulesRefresh, startEgressProxy, egressProxyOptionsFromEnv, egressProxyOn, approvalKeysFromEnv, loadSigningKey, readKeyring, overrideModeFromEnv, FileApprovalLedger, checkLatestVersion, readLatestCache, stateDir, ENGINE_VERSION, type IngressConfig, type IngressResult, type TaintReceipt, encoderConfigFromEnv, EncoderConfigError, KeyError } from "@acepaste/ingress";
import { JsonlReceiptStore, toStored, type ReceiptStore } from "./store.js";

const env = process.env;
const PORT = Number(env.PORT ?? 8787);
const MAX_BODY = 6 * 1024 * 1024;
/** POST /v1/scan-video carries the file as base64: about 45 MB of video */
const MAX_VIDEO_BODY = 64 * 1024 * 1024;
const PUBLIC_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "public");

// ---------- config ----------
const cfg: Partial<IngressConfig> = env.INGRESS_POLICY ? loadPolicyFile(env.INGRESS_POLICY) : {};
if (env.INGRESS_SIGNING_KEY) cfg.signingKey = env.INGRESS_SIGNING_KEY;
// ECDSA P-256 private key (PEM, or a path to one). Preferred: receipts become verifiable by anyone with the public key.
{
  // 0.12: permissions, P-256 and the keyring's active kid are checked at load; a loose key file refuses to start
  // unless INGRESS_ALLOW_LOOSE_KEY_PERMS=1, and a raw INGRESS_SIGNING_PRIVATE_KEY warns
  let k: ReturnType<typeof loadSigningKey>;
  try { k = loadSigningKey({ env, keyring: env.INGRESS_KEYRING ? readKeyring(env.INGRESS_KEYRING) : undefined }); }
  catch (e) {
    if (!(e instanceof KeyError)) throw e;
    const file = env.INGRESS_SIGNING_PRIVATE_KEY_FILE ? resolve(env.INGRESS_SIGNING_PRIVATE_KEY_FILE) : undefined;
    const fix = e.code === "key.missing"
      ? ` There is no file at ${file}. Make a key with:\n  npx -y @acepaste/ingress@${ENGINE_VERSION} --keygen --key-dir=<folder>\nthen set INGRESS_SIGNING_PRIVATE_KEY_FILE to the private key path it prints, or leave it unset to run with unsigned (chained only) receipts.`
      : "";
    process.stderr.write(`ingress: refusing to start: ${e.message} (${e.code}).${fix}\n`);
    process.exit(2);
  }
  for (const w of k?.warnings ?? []) process.stderr.write(`warning: ${w}\n`);
  if (k) cfg.signingPrivateKey = k.pem;
}
if (env.INGRESS_SANDBOX === "off" || env.INGRESS_SANDBOX === "escalate" || env.INGRESS_SANDBOX === "always") cfg.sandbox = env.INGRESS_SANDBOX;
Object.assign(cfg, cloakingConfigFromEnv(env, HONEST_USER_AGENT));
if (env.INGRESS_CLOAKING === "0") cfg.cloakingCheck = false;

// ---------- attack log + feed ----------
// The public feed shows attacks found on the public web: the attacking host, finding kinds, payload excerpts and
// outbound hosts. It never shows customer content: verdicts on text a customer submitted (/v1/scan, inline sources)
// and pages on private or unresolvable hosts are logged for the customer's own audit trail but never published.
const FEED_MAX = 500;
const feed: Record<string, unknown>[] = [];
const feedPath = env.INGRESS_FEED_FILE;
if (feedPath && existsSync(feedPath)) {
  try {
    const lines = readFileSync(feedPath, "utf8").split("\n").filter(Boolean).slice(-FEED_MAX);
    for (const l of lines) { try { feed.unshift(JSON.parse(l)); } catch { /* skip a torn line */ } }
    writeFileSync(feedPath, lines.join("\n") + (lines.length ? "\n" : "")); // compact on boot
  } catch { /* the feed is best-effort */ }
}
const isPublicHost = (h: unknown) => typeof h === "string" && /\./.test(h) && !/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|\[|.*\.(local|internal|lan|home|corp|test|invalid|localhost)$)/i.test(h);
const logPath = env.INGRESS_LOG;
const log = (e: Record<string, unknown>) => {
  const line = JSON.stringify(e) + "\n";
  if (logPath) { try { appendFileSync(logPath, line); } catch { /* best effort */ } } else process.stderr.write(line);
  if (e.event === "ingress.verdict" && isPublicHost(e.sourceHost) && !String(e.url ?? "").startsWith("inline:")) {
    const entry = {
      at: e.at, tier: e.tier, score: e.score, sourceHost: e.sourceHost, contentKind: e.contentKind,
      kinds: (e.findings as Array<{ kind: string }>).map((f) => f.kind),
      outboundHosts: e.outboundHosts,
      // 0.12: the attack log carries digests, never attacker text, so the feed carries none either
      payloadExcerpts: [] as string[],
      payloadDigests: ((e.decodedPayloadDigests as string[] | undefined) ?? []).slice(0, 6),
    };
    feed.unshift(entry);
    if (feed.length > FEED_MAX) feed.length = FEED_MAX;
    if (feedPath) { try { appendFileSync(feedPath, JSON.stringify(entry) + "\n"); } catch { /* best effort */ } }
  }
};

// 0.12: the request body's `override` releases nothing unless INGRESS_OVERRIDE_MODE=legacy. A suspect verdict is
// released by an out-of-band approval record (`approval` in /v1/scan, /v1/fetch, or POST /v1/release), signed with
// a key the calling agent does not hold (INGRESS_APPROVAL_KEY or INGRESS_APPROVAL_PUBLIC_KEY_FILE).
Object.assign(cfg, approvalKeysFromEnv(env), { overrideMode: overrideModeFromEnv(env) });
{ const enc = encoderConfigFromEnv(env); if (enc) cfg.encoder = enc; }
const engine = new IngressEngine(cfg, { log, ...(env.INGRESS_APPROVAL_LEDGER ? { approvalLedger: new FileApprovalLedger(env.INGRESS_APPROVAL_LEDGER) } : {}) });
// 0.13: the optional encoder (INGRESS_ENCODER_MODEL / INGRESS_ENCODER_SHA256 / INGRESS_ENCODER_MODE). In required mode
// a missing or mismatched model pin refuses to start, like a loose signing key; prefer mode warns once and falls back.
try { await engine.ready(); } catch (e) {
  if (e instanceof EncoderConfigError) { process.stderr.write(`ingress: refusing to start: ${e.message} (${e.code}). Fix the pin, or set INGRESS_ENCODER_MODE=prefer to fall back to the n-gram classifier.\n`); process.exit(2); }
  throw e;
}

// receipts say when this engine is behind the published version: the cached answer of the last status call (no network here)
engine.setLatestKnownVersion(readLatestCache(stateDir(env))?.latest);

// ---------- audit store ----------
const store: ReceiptStore = new JsonlReceiptStore({ path: env.INGRESS_RECEIPTS_FILE });
const retentionDays = Number(env.INGRESS_RETENTION_DAYS ?? 0);
if (retentionDays > 0) {
  store.prune(retentionDays);
  setInterval(() => store.prune(retentionDays), 6 * 3600 * 1000).unref();
}
function record(keyName: string, r: IngressResult) {
  try { store.put(toStored(keyName, r.receipt, [...new Set(r.findings.map((f) => f.kind))])); } catch { /* audit is best-effort, never blocks a verdict */ }
}

// ---------- keys + metering ----------
/** single-quoted for a POSIX shell, so a pasted command works with spaces in the path */
const shq = (x: string) => `'${x.replace(/'/g, `'\\''`)}'`;
/** INGRESS_KEYS_FILE, read and checked; a missing or malformed file stops the server with a fix, not a stack trace */
function readKeysFile(given: string): Record<string, Partial<KeyInfo>> {
  const path = resolve(given);
  const refuse = (why: string): never => { process.stderr.write(`ingress: refusing to start: ${why}\n`); process.exit(2); };
  const create = `  (umask 077; printf '{"%s": {"name": "acme", "rpm": 60, "daily": 5000}}\\n' "$(openssl rand -hex 32)" > ${shq(path)})\n` +
    `  then read the key back with: cat ${shq(path)}`;
  let raw = "";
  try { raw = readFileSync(path, "utf8"); }
  catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") refuse(`INGRESS_KEYS_FILE is set to ${given}, but there is no file at ${path}. Create it with:\n${create}\nor leave INGRESS_KEYS_FILE unset to run with no keys (an open server, for development only).`);
    if (code === "EACCES") refuse(`INGRESS_KEYS_FILE ${path} exists but this user can't read it; it should belong to the user running the server, with chmod 600.`);
    if (code === "EISDIR") refuse(`INGRESS_KEYS_FILE ${path} is a folder; point it at the keys file itself.`);
    refuse(`can't read INGRESS_KEYS_FILE ${path}: ${(e as Error).message}`);
  }
  let j: unknown;
  try { j = JSON.parse(raw); }
  catch (e) { refuse(`INGRESS_KEYS_FILE ${path} isn't valid JSON (${(e as Error).message}). It holds one entry per key: {"<key>": {"name": "acme", "rpm": 60, "daily": 5000}}. A fresh one:\n${create}`); }
  if (!j || typeof j !== "object" || Array.isArray(j)) refuse(`INGRESS_KEYS_FILE ${path} must hold a JSON object of keys: {"<key>": {"name": "acme", "rpm": 60, "daily": 5000}}`);
  if (Object.keys(j as object).some((k) => /^<.*>$/.test(k.trim()))) refuse(`INGRESS_KEYS_FILE ${path} still holds a placeholder like "<a long random key>" from the docs; replace it with a random key (openssl rand -hex 32).`);
  return j as Record<string, Partial<KeyInfo>>;
}
interface KeyInfo { name: string; rpm: number; daily: number }
const keyId = (k: string) => "key-" + createHash("sha256").update(k).digest("hex").slice(0, 12);
const keys = new Map<string, KeyInfo>();
if (env.INGRESS_KEYS_FILE) {
  const j = readKeysFile(env.INGRESS_KEYS_FILE);
  for (const [k, v] of Object.entries(j)) keys.set(k, { name: v.name ?? keyId(k), rpm: v.rpm ?? 60, daily: v.daily ?? 5000 });
} else if (env.INGRESS_KEYS) {
  for (const pair of env.INGRESS_KEYS.split(",")) { const [k, name] = pair.split(":"); if (k) keys.set(k.trim(), { name: (name ?? keyId(k.trim())).trim(), rpm: 60, daily: 5000 }); }
}
// the name is the tenant: receipts and quarantine are kept per name, so two keys may never share one by accident
{
  const names = [...keys.values()].map((k) => k.name);
  const dup = names.find((n, i) => names.indexOf(n) !== i);
  if (dup) throw new Error(`two API keys share the tenant name "${dup}"; give each key its own name`);
}
const open = keys.size === 0;

// ---------- quarantine (per customer key; never shared across keys, never on the public feed) ----------
interface QuarantineEntry { key: string; match: string; kind: "host" | "url" | "receipt"; reason: string; at: string }
const quarantinePath = env.INGRESS_QUARANTINE_FILE;
const quarantine: QuarantineEntry[] = [];
if (quarantinePath && existsSync(quarantinePath)) {
  for (const l of readFileSync(quarantinePath, "utf8").split("\n").filter(Boolean)) { try { const e = JSON.parse(l); if (e.removed) { const i = quarantine.findIndex((q) => q.key === e.key && q.match === e.match); if (i >= 0) quarantine.splice(i, 1); } else quarantine.push(e); } catch { /* skip */ } }
}
const persistQuarantine = (e: object) => { if (quarantinePath) { try { appendFileSync(quarantinePath, JSON.stringify(e) + "\n"); } catch { /* best effort */ } } };
const QUARANTINE_MAX_PER_KEY = 1000;
/** one spelling per address: lower-case scheme and host, no trailing dot, no default port, path decoded */
function normUrl(u: string): string | undefined {
  try {
    const x = new URL(u);
    x.hostname = x.hostname.replace(/\.$/, "");
    let path = x.pathname;
    try { path = decodeURIComponent(path); } catch { /* keep */ }
    return `${x.protocol}//${x.host}${path}${x.search}`;
  } catch { return undefined; }
}
const normHost = (h: string) => h.toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
function quarantinedFor(key: string, url: string | undefined): string | undefined {
  if (!url) return undefined;
  let host = "";
  try { host = normHost(new URL(url).hostname); } catch { /* not a URL */ }
  const nu = normUrl(url);
  const hit = quarantine.find((q) => q.key === key && ((q.kind === "host" && host && (host === q.match || host.endsWith("." + q.match))) || (q.kind === "url" && nu && nu.startsWith(q.match))));
  return hit ? `${hit.match} (${hit.reason || "no reason given"}, since ${hit.at})` : undefined;
}
if (open) process.stderr.write(JSON.stringify({ event: "ingress.warn", message: "no API keys configured; server is open (development only)" }) + "\n");

class Meter {
  private minute = new Map<string, { win: number; n: number }>();
  private day = new Map<string, { day: string; n: number }>();
  take(key: string, info: KeyInfo): { ok: true } | { ok: false; reason: string; retryAfter: number } {
    const now = Date.now();
    const win = Math.floor(now / 60000);
    const m = this.minute.get(key);
    if (!m || m.win !== win) this.minute.set(key, { win, n: 1 });
    else if (m.n >= info.rpm) return { ok: false, reason: "rate limit (per minute)", retryAfter: 60 - Math.floor((now % 60000) / 1000) };
    else m.n++;
    const today = new Date(now).toISOString().slice(0, 10);
    const d = this.day.get(key);
    if (!d || d.day !== today) this.day.set(key, { day: today, n: 1 });
    else if (d.n >= info.daily) return { ok: false, reason: "daily quota", retryAfter: 3600 };
    else d.n++;
    return { ok: true };
  }
  usage(key: string) { return { minute: this.minute.get(key)?.n ?? 0, today: this.day.get(key)?.n ?? 0 }; }
}
const meter = new Meter();

// ---------- http helpers ----------
function send(res: ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}) {
  const json = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(json), "cache-control": "no-store", "x-content-type-options": "nosniff", ...extra });
  res.end(json);
}
function sendFile(res: ServerResponse, name: string) {
  const path = normalize(join(PUBLIC_DIR, name));
  if (!path.startsWith(PUBLIC_DIR) || !existsSync(path)) return send(res, 404, { error: "not found" });
  const body = readFileSync(path);
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-length": body.length, "cache-control": "public, max-age=60", "x-content-type-options": "nosniff" });
  res.end(body);
}
async function readJson(req: IncomingMessage, limit: number = MAX_BODY): Promise<any> {
  const chunks: Buffer[] = []; let total = 0;
  for await (const c of req) { total += (c as Buffer).length; if (total > limit) throw new Error("body too large"); chunks.push(c as Buffer); }
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? JSON.parse(text) : {};
}
function auth(req: IncomingMessage): { key: string; info: KeyInfo } | null {
  if (open) return { key: "open", info: { name: "open", rpm: 600, daily: 100000 } };
  const m = (req.headers.authorization ?? "").match(/^Bearer\s+(\S+)$/i);
  if (!m) return null;
  const info = keys.get(m[1]);
  return info ? { key: m[1], info } : null;
}

// ---------- local guard ----------
const HOST = env.INGRESS_HOST || undefined;
const allowedHosts = (env.INGRESS_ALLOWED_HOSTS ?? "").split(",").map((h) => h.trim()).filter(Boolean);
const localGuard = isLoopbackBind(HOST) || allowedHosts.length > 0;

const server = createServer(async (req, res) => {
  const started = Date.now();
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  try {
    if (localGuard) {
      const origin = req.headers.origin;
      const v = checkLocalRequest({ host: req.headers.host, origin: Array.isArray(origin) ? origin[0] : origin }, { port: PORT, allowedHosts });
      if (!v.ok) {
        log({ event: "ingress.local_guard", at: new Date().toISOString(), reason: v.reason, path });
        return send(res, 403, { error: `refused: ${v.reason}` });
      }
    }
    // public, no key
    // public: the key that verifies this instance's receipts. It can verify, never sign.
    if (req.method === "GET" && (path === "/v1/public-key" || path === "/.well-known/ingress-receipt-key")) {
      const pk = engine.publicKey();
      return pk ? send(res, 200, pk) : send(res, 404, { error: "this instance signs receipts with a shared secret (HMAC), not a public key; set INGRESS_SIGNING_PRIVATE_KEY" });
    }
    if (req.method === "GET" && path === "/healthz") return send(res, 200, { ok: true, sandbox: engine.config.sandbox, keys: keys.size, receipts: store.stats("").total });
    if (req.method === "GET" && path === "/v1/status") {
      const latest = await checkLatestVersion({ dir: stateDir(env), env });
      engine.setLatestKnownVersion(latest.latest);
      return send(res, 200, { running: ENGINE_VERSION, published: latest.latest ?? null, checkedAt: latest.checkedAt ?? null, ...(latest.error ? { checkError: latest.error } : {}), ...(latest.disabled ? { checkDisabled: true } : {}), sandbox: engine.config.sandbox, advisories: engine.advisories().map((x) => x.message) });
    }
    if (req.method === "GET" && (path === "/" || path === "/feed")) return sendFile(res, "feed.html");
    if (req.method === "GET" && path === "/console") return sendFile(res, "console.html");
    if (req.method === "GET" && path === "/v1/feed") {
      const limit = Math.min(200, Number(url.searchParams.get("limit") ?? 50));
      return send(res, 200, { count: feed.length, items: feed.slice(0, limit) }, { "access-control-allow-origin": "*" });
    }

    // authed
    const a = auth(req);
    if (!a) return send(res, 401, { error: "missing or unknown API key" }, { "www-authenticate": "Bearer" });

    // audit reads do not consume the scan quota
    if (req.method === "GET" && (path === "/v1/receipts" || path === "/v1/receipts/export")) {
      const q = {
        key: a.info.name,
        url: url.searchParams.get("url") ?? undefined,
        host: url.searchParams.get("host") ?? undefined,
        tier: url.searchParams.get("tier") ?? undefined,
        kind: url.searchParams.get("kind") ?? undefined,
        since: url.searchParams.get("since") ?? undefined,
        until: url.searchParams.get("until") ?? undefined,
        limit: path.endsWith("export") ? 100000 : Number(url.searchParams.get("limit") ?? 100),
        offset: Number(url.searchParams.get("offset") ?? 0),
      };
      const out = store.query(q);
      if (path.endsWith("export")) {
        const body = JSON.stringify({ exportedAt: new Date().toISOString(), key: a.info.name, total: out.total, receipts: out.items }, null, 2);
        res.writeHead(200, { "content-type": "application/json", "content-disposition": 'attachment; filename="acepaste-receipts.json"', "content-length": Buffer.byteLength(body), "cache-control": "no-store" });
        return res.end(body);
      }
      return send(res, 200, { ...out, stats: store.stats(a.info.name) });
    }
    if (req.method === "GET" && path === "/v1/receipts/stats") return send(res, 200, store.stats(a.info.name));
    if (req.method === "GET" && path === "/v1/quarantine") return send(res, 200, { items: quarantine.filter((q) => q.key === a.info.name).map(({ key: _k, ...rest }) => rest) });

    // GET /v1/show?url=: the "what your agent sees" report as one static HTML page (same key, same quota as /v1/fetch)
    if (req.method === "GET" && path === "/v1/show") {
      const target = url.searchParams.get("url");
      if (!target || !/^https?:\/\//i.test(target) || target.length > 4096) return send(res, 400, { error: "url required (http or https)" });
      const ms = meter.take(a.key, a.info);
      if (!ms.ok) return send(res, 429, { error: ms.reason }, { "retry-after": String(ms.retryAfter) });
      const m = await show({ url: target, fetchOptions: { quarantineCheck: (u) => quarantinedFor(a.info.name, u) } }, cfg);
      log({ event: "ingress.usage", key: a.info.name, op: "show", tier: m.tier, ms: Date.now() - started, usage: meter.usage(a.key) });
      const html = Buffer.from(renderShowHtml(m), "utf8");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-length": html.length, "content-security-policy": SHOW_CSP, "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "cache-control": "no-store" });
      return res.end(html);
    }

    if (req.method !== "POST") return send(res, 405, { error: "method not allowed" });

    if (path === "/v1/verify") {
      const body = await readJson(req);
      if (!body.receipt || typeof body.receipt !== "object") return send(res, 400, { error: "receipt required" });
      return send(res, 200, IngressEngine.verifyReceipt(body.receipt as TaintReceipt, (body.receipt as TaintReceipt).signatureAlg === "ecdsa-p256-sha256" ? engine.publicKey()?.publicKeyPem : env.INGRESS_SIGNING_KEY));
    }

    // quarantine a source for this key, and see where it already reached (blast radius in this key's receipts)
    if (path === "/v1/quarantine" || path === "/v1/quarantine/remove") {
      const mq = meter.take(a.key, a.info);
      if (!mq.ok) return send(res, 429, { error: mq.reason }, { "retry-after": String(mq.retryAfter) });
      const body = await readJson(req);
      const raw = typeof body.host === "string" ? body.host : typeof body.url === "string" ? body.url : typeof body.receipt === "string" ? body.receipt : "";
      const kind: QuarantineEntry["kind"] = typeof body.host === "string" ? "host" : typeof body.url === "string" ? "url" : "receipt";
      let match = kind === "host" ? normHost(raw) : kind === "url" ? normUrl(raw) ?? "" : raw;
      if (!match || match.length > 2048) return send(res, 400, { error: "host, url or receipt required" });
      // a receipt names one past fetch; quarantine its address so later fetches of it are refused too
      let effKind = kind;
      if (kind === "receipt") { const rec = store.get(a.info.name, match); const nu = rec ? normUrl(rec.url) : undefined; if (nu) { match = nu; effKind = "url"; } }
      if (path.endsWith("remove")) {
        const i = quarantine.findIndex((q) => q.key === a.info.name && q.match === match);
        if (i >= 0) { quarantine.splice(i, 1); persistQuarantine({ key: a.info.name, match, removed: true, at: new Date().toISOString() }); }
        return send(res, 200, { removed: i >= 0 });
      }
      const e: QuarantineEntry = { key: a.info.name, match, kind: effKind, reason: String(body.reason ?? "").slice(0, 500), at: new Date().toISOString() };
      if (quarantine.filter((q) => q.key === e.key).length >= QUARANTINE_MAX_PER_KEY) return send(res, 409, { error: `quarantine list is full (${QUARANTINE_MAX_PER_KEY} entries for this key)` });
      if (!quarantine.some((q) => q.key === e.key && q.match === e.match)) { quarantine.push(e); persistQuarantine(e); }
      const reached = kind === "host"
        ? store.query({ key: a.info.name, host: match, limit: 1000 }).items.concat(store.query({ key: a.info.name, limit: 100000 }).items.filter((r) => r.sourceHost.endsWith("." + match)))
        : effKind === "url" ? store.query({ key: a.info.name, limit: 100000 }).items.filter((r) => (normUrl(r.url) ?? "").startsWith(match))
        : [store.get(a.info.name, match)].filter((x): x is NonNullable<typeof x> => !!x);
      log({ event: "ingress.quarantine", key: a.info.name, kind, reached: reached.length });
      return send(res, 200, {
        quarantined: { match, kind: e.kind, reason: e.reason, at: e.at },
        // where it already reached: every stored receipt from that source, newest first. Only what passed through this service is visible.
        blastRadius: { receipts: reached.length, delivered: reached.filter((r) => r.tier === "clean" || r.overridden).length, items: reached.slice(0, 200) },
        note: "Future fetches and scans of this source by your key are refused. Content delivered before now may already sit in caches, summaries or memory outside this service; review the delivered receipts listed here.",
      });
    }

    // scan / fetch consume the quota
    const m = meter.take(a.key, a.info);
    if (!m.ok) return send(res, 429, { error: m.reason }, { "retry-after": String(m.retryAfter) });
    // a video is the one body that is routinely larger than a page: its own, higher limit, on its own route only
    const body = await readJson(req, path === "/v1/scan-video" ? MAX_VIDEO_BODY : MAX_BODY);

    if (path === "/v1/fetch") {
      if (typeof body.url !== "string") return send(res, 400, { error: "url required" });
      const r = await engine.fetch(body.url, { override: body.override === true, approval: body.approval, quarantineCheck: (u) => quarantinedFor(a.info.name, u) });
      record(a.info.name, r);
      log({ event: "ingress.usage", key: a.info.name, op: "fetch", tier: r.tier, ms: Date.now() - started, usage: meter.usage(a.key) });
      return send(res, r.tier === "clean" || r.overridden ? 200 : r.tier === "unreachable" ? 502 : 422, r);
    }
    if (path === "/v1/release") {
      // { approval }: release a suspect verdict this instance withheld, by the receipt digest the approval names
      const r = engine.release(body.approval);
      if ("refused" in r) return send(res, 403, { released: false, code: r.refused });
      record(a.info.name, r);
      log({ event: "ingress.usage", key: a.info.name, op: "release", tier: r.tier, ms: Date.now() - started, usage: meter.usage(a.key) });
      return send(res, 200, r);
    }
    if (path === "/v1/scan") {
      if (typeof body.content !== "string") return send(res, 400, { error: "content required" });
      // optional hints: kind (the channel: "log", "email", ...), trust (1-6), channel, sender
      const hints = parseScanHints(body);
      const r = await engine.scan(body.content, { url: body.source, contentType: body.contentType, isHtml: body.isHtml, override: body.override === true, approval: body.approval, quarantined: quarantinedFor(a.info.name, typeof body.source === "string" ? body.source : undefined), ...hints });
      record(a.info.name, r);
      log({ event: "ingress.usage", key: a.info.name, op: "scan", tier: r.tier, ms: Date.now() - started, usage: meter.usage(a.key) });
      return send(res, r.tier === "clean" || r.overridden ? 200 : r.tier === "unreachable" ? 502 : 422, r);
    }
    if (path === "/v1/scan-image") {
      // { image: base64, caption?, source?, override?, trust?, channel?, sender? }. Reading the pixels needs the
      // vision helper on the machine this service runs on (macOS); elsewhere the file's metadata and structure are
      // checked and the result's coverage says the picture itself was not read.
      if (typeof body.image !== "string" || !body.image) return send(res, 400, { error: "image (base64) required" });
      const r = await engine.scanImage(Buffer.from(body.image, "base64"), { url: typeof body.source === "string" ? body.source : undefined, caption: typeof body.caption === "string" ? body.caption.slice(0, 2000) : undefined, override: body.override === true, quarantined: quarantinedFor(a.info.name, typeof body.source === "string" ? body.source : undefined), source: parseScanHints(body).source,
        // capture: "viewport" says the picture is a capture of a page's content area (a browser tool's screenshot); pageHost: the site that page is on
        screen: body.capture === "viewport" || body.capture === "window" ? { capture: body.capture, pageHost: typeof body.pageHost === "string" ? body.pageHost.slice(0, 253) : undefined } : undefined });
      record(a.info.name, r);
      log({ event: "ingress.usage", key: a.info.name, op: "scan-image", tier: r.tier, ms: Date.now() - started, usage: meter.usage(a.key) });
      return send(res, r.tier === "clean" || r.overridden ? 200 : 422, r);
    }
    if (path === "/v1/scan-video") {
      // { video: base64, captions?, source?, override?, trust?, channel?, sender?, maxSeconds?, maxFrames? }. Reading the
      // frames needs the vision helper on the machine this service runs on (macOS); elsewhere the result's
      // coverage says the frames were not read. coverage.video says how much of the video was read.
      if (typeof body.video !== "string" || !body.video) return send(res, 400, { error: "video (base64) required" });
      const r = await engine.scanVideo(Buffer.from(body.video, "base64"), {
        url: typeof body.source === "string" ? body.source : undefined, captions: typeof body.captions === "string" ? body.captions.slice(0, 2_000_000) : undefined, override: body.override === true,
        quarantined: quarantinedFor(a.info.name, typeof body.source === "string" ? body.source : undefined), source: parseScanHints(body).source,
        maxSeconds: typeof body.maxSeconds === "number" ? body.maxSeconds : undefined, maxFrames: typeof body.maxFrames === "number" ? body.maxFrames : undefined,
      });
      record(a.info.name, r);
      log({ event: "ingress.usage", key: a.info.name, op: "scan-video", tier: r.tier, ms: Date.now() - started, usage: meter.usage(a.key) });
      return send(res, r.tier === "clean" || r.overridden ? 200 : 422, r);
    }
    return send(res, 404, { error: "not found" });
  } catch (e) {
    const msg = (e as Error).message;
    return send(res, msg === "body too large" ? 413 : msg?.startsWith("Unexpected") ? 400 : 500, { error: msg });
  }
});

// INGRESS_HOST=127.0.0.1 keeps a local gate off the network; unset, it listens on every interface (what a hosted deployment needs)
server.listen(PORT, HOST, () => process.stderr.write(JSON.stringify({ event: "ingress.listen", host: HOST ?? "all interfaces", port: PORT, open, sandbox: engine.config.sandbox, audit: !!env.INGRESS_RECEIPTS_FILE, localGuard }) + "\n"));

// The blocklists the egress gate uses go stale. On a person's machine (a loopback bind) this service is the one
// process that is always running, so it starts the refresh (a separate, detached process) when it starts and
// looks again every six hours. Nothing here waits for it. INGRESS_BLOCKLIST_AUTO=off turns it off. A hosted
// deployment gates content for others and brokers nobody's actions: it has no use for the lists.
if (isLoopbackBind(HOST)) {
  startBlocklistRefresh();
  startProRulesRefresh();
  setInterval(() => { startBlocklistRefresh(); startProRulesRefresh(); }, 6 * 3600 * 1000).unref();
}

// INGRESS_EGRESS_PROXY=on, on a person's machine: this service also runs the egress proxy (127.0.0.1 only, its
// own port, INGRESS_EGRESS_PROXY_PORT, default 8788), so it is up before any agent session starts. The hooks
// start one themselves when none is running; this is the always-on way. See docs/EGRESS.md.
if (isLoopbackBind(HOST) && egressProxyOn(env)) {
  startEgressProxy(egressProxyOptionsFromEnv(env))
    .then((p) => process.stderr.write(JSON.stringify({ event: "ingress.egress-proxy.listen", host: "127.0.0.1", port: p.port }) + "\n"))
    .catch((e) => process.stderr.write(JSON.stringify({ event: "ingress.egress-proxy.failed", reason: String((e as Error).message ?? e) }) + "\n"));
}
