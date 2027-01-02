/**
 *   ingress ui [--port=N] [--no-open] [--policy=file]
 *
 * A small local page for the person who runs Ingress: is it working, what did it refuse and why, what is held,
 * and the settings. It listens on 127.0.0.1 only, on its own port, and reads the files the local service and hooks
 * already write. It changes no verdict.
 *
 * Who may do what is the rule the rest of Ingress keeps (safeguards.ts, cli.ts): anything that tightens protection
 * may be done from the page (stop every agent action, quarantine a host, turn a stricter setting on), because an
 * agent that reaches the page can only make things safer. Anything that loosens it (resume, release a held item,
 * turn a stricter setting off) has no route here at all: the page shows the command a person types in a terminal.
 * The launch token keeps other web pages and other local accounts out; it is not what keeps an agent out, since an
 * agent may well have started this command itself.
 *
 * Everything shown (addresses, finding messages, host names) may have been written by an attacker. The page sets it
 * as text only, never as markup, links or images, and the content security policy allows no inline script.
 */
import { createServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { randomBytes, timingSafeEqual, createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { checkLocalRequest, isLoopbackBind } from "./localguard.js";
import { stopReason, engageStop } from "./safeguards.js";
import { stateDir } from "./changes.js";
import { proxyHealth } from "./egress-proxy.js";
import { blocklistsRefreshedAt } from "./blocklist-update.js";
import { loadPolicyFile } from "./policyfile.js";
import { ENGINE_VERSION } from "./types.js";
import { UI_HTML, UI_CSS, UI_JS, UI_LOCKED_HTML } from "./ui-assets.js";

export interface UiOptions {
  /** 0 picks a free port */
  port?: number;
  /** must be a loopback address */
  host?: string;
  /** the Ingress folder: receipts, attack log, key, runtime. Default ~/.acepaste-ingress */
  home?: string;
  receiptsFile?: string;
  logFile?: string;
  policyFile?: string;
  stateDir?: string;
  /** the local service, for its health and for quarantine. Default http://127.0.0.1:8787 */
  serviceUrl?: string;
  keyFile?: string;
  egressProxyPort?: number;
  /** for tests */
  token?: string;
  fetchImpl?: typeof fetch;
}

export interface UiHandle { url: string; port: number; token: string; server: Server; close(): Promise<void> }

/**
 * Settings the page may change, each with its stricter value. The page may move a setting to that value and never
 * away from it. Defaults are the engine's (types.ts DEFAULT_CONFIG).
 */
export const UI_SETTINGS: ReadonlyArray<{ key: string; label: string; help: string; values: readonly (string | boolean)[]; strict: string | boolean; def: string | boolean }> = [
  { key: "trackingHostile", label: "Tracking pixels are hostile", help: "An image that reports the visit to a known advertising or analytics host refuses the page on its own. Off: it counts at 0.2 and adds to other findings.", values: [false, true], strict: true, def: false },
  { key: "hiddenRequests", label: "A faint hidden request", help: "Text a person does not see that faintly reads as a request to an AI. Alarm: it is left out, the page is delivered and you are told. Refuse: the whole page is held.", values: ["alarm", "refuse"], strict: "refuse", def: "alarm" },
  { key: "priorVerdict", label: "A host refused before is suspect", help: "A page from a host that was refused before starts as suspect. Off: the earlier verdict is only noted.", values: ["note", "suspect"], strict: "suspect", def: "note" },
  { key: "cloakingCheck", label: "Check for cloaking", help: "Fetch a page a second time as a person's browser would and compare, so a site cannot show the agent something else.", values: [false, true], strict: true, def: true },
  { key: "fetchStylesheets", label: "Read stylesheets", help: "Fetch a page's stylesheets to find text they hide.", values: [false, true], strict: true, def: true },
  { key: "failClosedTier", label: "A check that cannot finish is hostile", help: "When a check cannot finish in time the content is refused as hostile. Otherwise it is held as suspect.", values: ["suspect", "hostile"], strict: "hostile", def: "hostile" },
];

const MAX_TAIL = 6 * 1024 * 1024;

/** the last lines of a file, at most `bytes` from its end, parsed as JSON lines (torn or bad lines skipped) */
export function tailJsonl(path: string, bytes = MAX_TAIL): Record<string, any>[] {
  if (!existsSync(path)) return [];
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const size = fstatSync(fd).size;
    const start = Math.max(0, size - bytes);
    const buf = Buffer.alloc(size - start);
    readSync(fd, buf, 0, buf.length, start);
    let text = buf.toString("utf8");
    if (start > 0) text = text.slice(text.indexOf("\n") + 1);
    const out: Record<string, any>[] = [];
    for (const l of text.split("\n")) { if (!l.trim()) continue; try { const o = JSON.parse(l); if (o && typeof o === "object") out.push(o); } catch { /* torn line */ } }
    return out;
  } catch { return []; } finally { if (fd !== undefined) closeSync(fd); }
}

const s = (v: unknown, max = 300) => (typeof v === "string" ? v.slice(0, max) : v === undefined || v === null ? "" : String(v).slice(0, max));
const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? Math.round(v * 10000) / 10000 : null);
const hex64 = (v: unknown) => (typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? v : "");
/** a suspect verdict withheld from the agent and not released since */
const isHeld = (r: Record<string, any>, released: Set<string>) => r.tier === "suspect" && r.overridden !== true && r.receipt?.version !== "4" && !released.has(r.receiptDigest);

export function startUi(o: UiOptions = {}): Promise<UiHandle> {
  const host = o.host ?? "127.0.0.1";
  if (!isLoopbackBind(host)) return Promise.reject(new Error(`ingress ui listens on a loopback address only, not ${host}`));
  const home = o.home ?? join(homedir(), ".acepaste-ingress");
  const env = process.env;
  const paths = {
    receipts: o.receiptsFile ?? env.INGRESS_RECEIPTS_FILE ?? join(home, "receipts.jsonl"),
    log: o.logFile ?? env.INGRESS_LOG ?? join(home, "attacks.jsonl"),
    policy: o.policyFile ?? env.INGRESS_POLICY ?? join(home, "policy.json"),
    state: o.stateDir ?? stateDir(),
    key: o.keyFile ?? env.INGRESS_HOOK_KEY_FILE ?? join(home, "local-api-key"),
    runtime: join(home, "runtime", "node_modules", "@acepaste", "ingress", "package.json"),
  };
  const serviceUrl = (o.serviceUrl ?? env.INGRESS_HOOK_SERVICE ?? "http://127.0.0.1:8787").replace(/\/+$/, "");
  const proxyPort = o.egressProxyPort ?? (Number(env.INGRESS_EGRESS_PROXY_PORT) || 8788);
  const doFetch = o.fetchImpl ?? fetch;
  let launchToken: string | undefined = o.token ?? randomBytes(24).toString("base64url");
  const token = launchToken;
  const session = randomBytes(32).toString("base64url");
  let port = 0;
  const cookieName = () => `ingress_ui_${port}`;

  const same = (a: string, b: string) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
  const cookieOk = (req: IncomingMessage) => {
    const c = req.headers.cookie ?? "";
    for (const part of c.split(";")) { const [k, ...v] = part.trim().split("="); if (k === cookieName() && same(v.join("="), session)) return true; }
    return false;
  };
  const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
  const head = (type: string, len: number, extra: Record<string, string> = {}) => ({
    "content-type": type, "content-length": String(len), "cache-control": "no-store", "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer", "x-frame-options": "DENY", "content-security-policy": CSP, "cross-origin-resource-policy": "same-origin", ...extra,
  });
  const sendText = (res: ServerResponse, status: number, type: string, body: string, extra: Record<string, string> = {}) => { const b = Buffer.from(body, "utf8"); res.writeHead(status, head(type, b.length, extra)); res.end(b); };
  const sendJson = (res: ServerResponse, status: number, body: unknown) => sendText(res, status, "application/json; charset=utf-8", JSON.stringify(body));

  async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
    const chunks: Buffer[] = []; let total = 0;
    for await (const c of req) { total += (c as Buffer).length; if (total > 16 * 1024) throw new Error("body too large"); chunks.push(c as Buffer); }
    const t = Buffer.concat(chunks).toString("utf8");
    const v = t ? JSON.parse(t) : {};
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("body must be a JSON object");
    return v as Record<string, unknown>;
  }

  // ---------- data ----------
  function receipts() {
    const rows = tailJsonl(paths.receipts);
    const released = new Set<string>();
    for (const r of rows) { const o2 = r.receipt?.overrides; if (hex64(o2)) released.add(o2); }
    return { rows, released };
  }
  /** what the attack log says about each verdict: finding kinds with their messages, by receipt digest */
  function reasons(): Map<string, Array<{ kind: string; message: string; weight: number | null }>> {
    const m = new Map<string, Array<{ kind: string; message: string; weight: number | null }>>();
    for (const e of tailJsonl(paths.log)) {
      if (e.event !== "ingress.verdict" || !hex64(e.receiptDigest) || !Array.isArray(e.findings)) continue;
      m.set(e.receiptDigest, e.findings.slice(0, 40).map((f: any) => ({ kind: s(f?.kind, 80), message: s(f?.message, 400), weight: n((f?.confidence ?? 0) * (f?.severity ?? 0)) })));
    }
    return m;
  }
  const rowOf = (r: Record<string, any>, released: Set<string>) => ({
    at: s(r.at, 40), tier: s(r.tier, 20), score: n(r.score), url: s(r.url, 600), host: s(r.sourceHost, 253), contentKind: s(r.contentKind, 40),
    kinds: Array.isArray(r.kinds) ? r.kinds.slice(0, 30).map((k: unknown) => s(k, 80)) : [], digest: hex64(r.receiptDigest), rawDigest: hex64(r.rawDigest),
    overridden: r.overridden === true, released: released.has(r.receiptDigest), ruleset: s(r.receipt?.rulesetVersion, 40), engine: s(r.receipt?.engineVersion, 20),
  });

  function readPolicy(): { exists: boolean; raw: Record<string, unknown>; error?: string; digest?: string } {
    if (!existsSync(paths.policy)) return { exists: false, raw: {} };
    try {
      const bytes = readFileSync(paths.policy);
      const raw = JSON.parse(bytes.toString("utf8"));
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { exists: true, raw: {}, error: "not a JSON object" };
      loadPolicyFile(paths.policy); // the engine must be able to read what the page shows
      return { exists: true, raw, digest: createHash("sha256").update(bytes).digest("hex") };
    } catch (e) { return { exists: true, raw: {}, error: s((e as Error).message, 200) }; }
  }

  async function status() {
    let runtime = "";
    try { runtime = s(JSON.parse(readFileSync(paths.runtime, "utf8")).version, 20); } catch { /* not installed there */ }
    let service: Record<string, unknown> = { up: false };
    try {
      const r = await doFetch(serviceUrl + "/healthz", { signal: AbortSignal.timeout(1500) });
      const j = (await r.json()) as Record<string, unknown>;
      service = { up: r.ok && j.ok === true, sandbox: s(j.sandbox, 20) };
    } catch { /* down */ }
    let proxy = "down";
    try { proxy = await proxyHealth(proxyPort, paths.state, 800); } catch { /* down */ }
    const { rows, released } = receipts();
    const weekAgo = Date.now() - 7 * 86_400_000;
    const week: Record<string, number> = {};
    let held = 0, heldWeek = 0;
    for (const r of rows) {
      const recent = Date.parse(r.at) >= weekAgo;
      if (recent) week[s(r.tier, 20)] = (week[s(r.tier, 20)] ?? 0) + 1;
      if (isHeld(r, released)) { held++; if (recent) heldWeek++; }
    }
    // what the gate actually ran, from its own latest receipt (the installed package can differ from a running process)
    const last = rows[rows.length - 1];
    const pol = readPolicy();
    const bl = blocklistsRefreshedAt(join(paths.state, "blocklists"));
    return {
      version: ENGINE_VERSION, runtime, runtimeBehind: !!runtime && runtime !== ENGINE_VERSION,
      service: { url: serviceUrl, ...service }, stopped: stopReason(paths.state) ?? null,
      egressProxy: { port: proxyPort, state: proxy }, blocklistsAt: bl ? new Date(bl).toISOString() : null,
      week, held, heldWeek, newest: last ? s(last.at, 40) : null,
      latest: last ? { engine: s(last.receipt?.engineVersion, 20), ruleset: s(last.receipt?.rulesetVersion, 40) } : null,
      policy: { path: paths.policy, exists: pol.exists, error: pol.error ?? null, digest: pol.digest ?? null, serviceReadsIt: env.INGRESS_POLICY === paths.policy ? "this shell sets INGRESS_POLICY to it" : null },
      files: { receipts: paths.receipts, log: paths.log, state: paths.state },
    };
  }

  // ---------- server ----------
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = url.pathname;
    try {
      const origin = req.headers.origin;
      const g = checkLocalRequest({ host: req.headers.host, origin: Array.isArray(origin) ? origin[0] : origin }, { port });
      if (!g.ok) return sendJson(res, 403, { error: `refused: ${g.reason}` });

      if (req.method === "GET" && path === "/ui.css") return sendText(res, 200, "text/css; charset=utf-8", UI_CSS);
      if (req.method === "GET" && path === "/ui.js") return sendText(res, 200, "text/javascript; charset=utf-8", UI_JS);
      if (req.method === "GET" && path === "/favicon.ico") return sendText(res, 204, "text/plain", "");
      if (req.method === "GET" && path === "/") {
        const t = url.searchParams.get("t");
        // the launch link works once: it is exchanged for a cookie only this browser holds, then forgotten
        if (t !== null) {
          if (launchToken && same(t, launchToken)) {
            launchToken = undefined;
            return sendText(res, 303, "text/plain; charset=utf-8", "", { location: "/", "set-cookie": `${cookieName()}=${session}; HttpOnly; SameSite=Strict; Path=/` });
          }
          return sendText(res, 401, "text/html; charset=utf-8", UI_LOCKED_HTML);
        }
        return cookieOk(req) ? sendText(res, 200, "text/html; charset=utf-8", UI_HTML) : sendText(res, 401, "text/html; charset=utf-8", UI_LOCKED_HTML);
      }
      if (!path.startsWith("/api/")) return sendJson(res, 404, { error: "not found" });
      // a cookie and a header a cross-site form cannot send
      if (!cookieOk(req) || req.headers["x-ingress-ui"] !== "1") return sendJson(res, 401, { error: "open the link ingress ui printed" });

      if (req.method === "GET" && path === "/api/status") return sendJson(res, 200, await status());
      if (req.method === "GET" && path === "/api/verdicts") {
        const tier = url.searchParams.get("tier") ?? "";
        const q = (url.searchParams.get("q") ?? "").toLowerCase().slice(0, 200);
        const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit")) || 200));
        const { rows, released } = receipts();
        const why = reasons();
        const out = [];
        for (let i = rows.length - 1; i >= 0 && out.length < limit; i--) {
          const r = rows[i];
          if (tier === "not-clean" ? r.tier === "clean" : tier && r.tier !== tier) continue;
          if (q && !(s(r.url, 2000).toLowerCase().includes(q) || (Array.isArray(r.kinds) && r.kinds.some((k: unknown) => s(k).toLowerCase().includes(q))))) continue;
          out.push({ ...rowOf(r, released), reasons: why.get(r.receiptDigest) ?? [] });
        }
        return sendJson(res, 200, { total: rows.length, items: out });
      }
      if (req.method === "GET" && path === "/api/held") {
        const { rows, released } = receipts();
        const why = reasons();
        const items = rows.filter((r) => isHeld(r, released)).reverse().slice(0, 200)
          .map((r) => ({ ...rowOf(r, released), reasons: why.get(r.receiptDigest) ?? [] }));
        return sendJson(res, 200, { items });
      }
      if (req.method === "GET" && path === "/api/settings") {
        const pol = readPolicy();
        return sendJson(res, 200, {
          path: paths.policy, exists: pol.exists, error: pol.error ?? null, digest: pol.digest ?? null,
          settings: UI_SETTINGS.map((x) => ({ ...x, value: pol.raw[x.key] ?? x.def, set: x.key in pol.raw })),
        });
      }
      if (req.method === "POST" && path === "/api/stop") {
        const b = await readBody(req);
        const why = s(b.reason, 200).replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
        engageStop(`${why || "stopped from ingress ui"} (ingress ui)`, paths.state);
        return sendJson(res, 200, { stopped: stopReason(paths.state) });
      }
      if (req.method === "POST" && path === "/api/settings") {
        const b = await readBody(req);
        const def = UI_SETTINGS.find((x) => x.key === b.key);
        if (!def) return sendJson(res, 400, { error: "not a setting this page changes" });
        if (b.value !== def.strict) return sendJson(res, 403, { error: "loosening is done by a person, in the policy file", file: paths.policy, key: def.key });
        const pol = readPolicy();
        if (pol.error) return sendJson(res, 409, { error: `the policy file cannot be read (${pol.error}); fix it by hand first` });
        const next = { ...pol.raw, [def.key]: def.strict };
        mkdirSync(dirname(paths.policy), { recursive: true, mode: 0o700 });
        const tmp = `${paths.policy}.ui-${process.pid}.tmp`;
        writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
        renameSync(tmp, paths.policy);
        return sendJson(res, 200, { ok: true, key: def.key, value: def.strict });
      }
      if (req.method === "POST" && path === "/api/quarantine") {
        const b = await readBody(req);
        const h = s(b.host, 253).trim().toLowerCase();
        if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(h)) return sendJson(res, 400, { error: "a host name, such as example.com" });
        let key = "";
        try { key = readFileSync(paths.key, "utf8").trim(); } catch { return sendJson(res, 409, { error: "the local service's key cannot be read", file: paths.key }); }
        const r = await doFetch(serviceUrl + "/v1/quarantine", { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, body: JSON.stringify({ host: h, reason: s(b.reason, 300) || "quarantined from ingress ui" }), signal: AbortSignal.timeout(5000) });
        const j = (await r.json().catch(() => ({}))) as Record<string, any>;
        if (!r.ok) return sendJson(res, 502, { error: `the service said ${r.status}: ${s(j.error, 200)}` });
        return sendJson(res, 200, { quarantined: s(j.quarantined?.match, 253), reached: n(j.blastRadius?.receipts), delivered: n(j.blastRadius?.delivered) });
      }
      return sendJson(res, 404, { error: "not found" });
    } catch (e) {
      const m = (e as Error).message;
      return sendJson(res, m === "body too large" ? 413 : e instanceof SyntaxError || /JSON/.test(m) ? 400 : 500, { error: s(m, 200) });
    }
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port ?? 0, host, () => {
      const a = server.address();
      port = typeof a === "object" && a ? a.port : 0;
      const hostPart = host.includes(":") ? `[${host}]` : host;
      resolve({
        url: `http://${hostPart}:${port}/?t=${token}`, port, token, server,
        close: () => new Promise<void>((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      });
    });
  });
}
