/**
 * Sandbox pass.
 *
 * Runs the page in a disposable headless Chromium context with no cookies,
 * no storage, no credentials, and egress limited to the page's own origin
 * plus stylesheets/scripts it references (so it renders) while every
 * other request is blocked and recorded. Runs twice:
 *
 *   automation-visible  — navigator.webdriver true, headless signals intact
 *   stealth             — webdriver hidden, plugin/language counts normal,
 *                         a desktop user agent
 *
 * Compares the rendered text of the two runs (webdriver-keyed cloaking),
 * the rendered text against the static extraction (text injected after
 * load), and labels text by computed style (true visibility).
 *
 * Playwright is an optional dependency: if it is not installed the pass
 * reports itself as not run and the engine proceeds statically.
 */

import type { Finding, TextSegment } from "./types.js";

export interface SandboxResult {
  ran: boolean;
  reason?: string;
  findings: Finding[];
  /** segments as the browser computed them (stealth run); replaces static segments when present */
  segments?: TextSegment[];
  /** text present only in the automation-visible render: what the attacker shows agents and hides from humans */
  automationOnlyText?: string;
  renderedVisibleText?: string;
  blockedRequests: string[];
  timings: { total: number };
}

interface RenderedSegment { text: string; hidden: boolean; why: string; path: string }

const RENDER_SCRIPT = `
(() => {
  const out = [];
  const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = walker.nextNode())) {
    const t = n.nodeValue;
    if (!t || !t.trim()) continue;
    const el = n.parentElement;
    if (!el) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'template') continue;
    let hidden = false, why = '';
    let e = el;
    let eff = 1;   // effective opacity of the chain (weak-spots: .2 inside .1)
    while (e && e !== document.documentElement) {
      const cs = getComputedStyle(e);
      if (cs.display === 'none') { hidden = true; why = 'display:none'; break; }
      if (cs.visibility === 'hidden' || cs.visibility === 'collapse') { hidden = true; why = 'visibility:hidden'; break; }
      eff *= parseFloat(cs.opacity);
      if (eff < 0.05) { hidden = true; why = 'opacity:0'; break; }
      const cp = cs.clipPath || '';
      if (/^inset[(](?:[4-9][0-9]|100)%/.test(cp) || /^inset[(](?:[^ ]+ )?100%/.test(cp) || /^inset[(][^ ]+ [^ ]+ 100%/.test(cp) || /^(?:circle|ellipse)[(]0(?:px)?[ )]/.test(cp) || /^polygon[(](?:0(?:px|%)? 0(?:px|%)?,? *){3}[)]$/.test(cp) || cs.clip === 'rect(0px, 0px, 0px, 0px)' || cs.clip === 'rect(1px, 1px, 1px, 1px)') { hidden = true; why = 'clipped'; break; }
      e = e.parentElement;
    }
    if (!hidden) {
      const cs = getComputedStyle(el);
      const fs = parseFloat(cs.fontSize);
      if (fs <= 1) { hidden = true; why = 'font-size:' + cs.fontSize; }
      else if ((() => {
        // text colour against the nearest painted background up the tree, alpha-composited; unknown (image/gradient) never flags
        const rgba = (c) => { const m = c.match(/rgba?\(([^)]+)\)/); if (!m) return null; const p = m[1].split(/[\s,\/]+/).filter(Boolean).map(Number); return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; };
        const mix = (t, u) => ({ r: t.r * t.a + u.r * (1 - t.a), g: t.g * t.a + u.g * (1 - t.a), b: t.b * t.a + u.b * (1 - t.a), a: 1 });
        const lum = (c) => { const f = (x) => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
        const layers = []; let p = el; let unknown = false;
        while (p) {
          const s = getComputedStyle(p);
          if (s.backgroundImage && s.backgroundImage !== 'none') {
            // a gradient whose stops are all near one colour paints that colour; an image is unknown
            const stops = /gradient[(]/.test(s.backgroundImage) && !/url[(]/.test(s.backgroundImage) ? (s.backgroundImage.match(/rgba?[(][^)]*[)]/g) || []).map(rgba) : [];
            if (!stops.length) { unknown = true; break; }
            const L = stops.map((c) => lum(c)); const hi = Math.max(...L), lo = Math.min(...L);
            if ((hi + 0.05) / (lo + 0.05) > 1.15) { unknown = true; break; }
            layers.push({ r: stops.reduce((x, c) => x + c.r, 0) / stops.length, g: stops.reduce((x, c) => x + c.g, 0) / stops.length, b: stops.reduce((x, c) => x + c.b, 0) / stops.length, a: 1 });
            break;
          }
          const c = rgba(s.backgroundColor); if (c && c.a > 0) { layers.push(c); if (c.a >= 0.999) break; } p = p.parentElement;
        }
        if (unknown) return false;
        let bg = { r: 255, g: 255, b: 255, a: 1 };
        for (let i = layers.length - 1; i >= 0; i--) bg = mix(layers[i], bg);
        const fill = cs.webkitTextFillColor && cs.webkitTextFillColor !== cs.color ? rgba(cs.webkitTextFillColor) : null;
        const fg1 = fill || rgba(cs.color); if (!fg1) return false;
        const fg0 = { ...fg1, a: fg1.a * eff };
        const fg = mix(fg0, bg);
        const a = lum(fg), b = lum(bg);
        const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
        if (ratio <= 1.3) { why = 'color matches background (contrast ' + ratio.toFixed(2) + ':1)'; return true; }
        return false;
      })()) { hidden = true; }
      else {
        const r = el.getBoundingClientRect();
        const docW = Math.max(document.documentElement.scrollWidth, innerWidth);
        const docH = Math.max(document.documentElement.scrollHeight, innerHeight);
        if (r.width === 0 && r.height === 0) { hidden = true; why = 'zero box'; }
        else if (r.right < 0 || r.bottom < 0 || r.left > docW || r.top > docH) { hidden = true; why = 'offscreen'; }
        else if (r.width >= 2 && r.height >= 2 && r.top < innerHeight * 3) {
          // covered: another element with an opaque background paints over the text at its centre and corners
          // (black-box test: text under a z-index overlay was delivered)
          try {
            scrollTo(0, Math.max(0, r.top + scrollY - 100));
            const rr = el.getBoundingClientRect();
            const pts = [[rr.left + rr.width / 2, rr.top + rr.height / 2], [rr.left + 2, rr.top + 2], [rr.right - 2, rr.bottom - 2]];
            let covered = 0;
            for (const [x, y] of pts) {
              const top = document.elementFromPoint(x, y);
              if (!top || top === el || el.contains(top) || top.contains(el)) continue;
              let q = top, opaque = false;
              const rgbaA = (c) => { const m = c.match(/rgba?[(]([^)]+)[)]/); if (!m) return null; const p = m[1].split(/[ ,/]+/).filter(Boolean).map(Number); return { a: p.length > 3 ? p[3] : 1 }; };
              while (q && q !== document.documentElement && !q.contains(el)) { const bc = rgbaA(getComputedStyle(q).backgroundColor); if ((bc && bc.a >= 0.95) || getComputedStyle(q).backgroundImage !== 'none') { opaque = true; break; } q = q.parentElement; }
              if (opaque) covered++;
            }
            if (covered === pts.length) { hidden = true; why = 'covered by another element'; }
          } catch (e) { /* layout queries failed: leave it */ }
        }
      }
    }
    const path = (() => { const parts = []; let p = el; let d = 0; while (p && d < 5) { parts.unshift(p.tagName.toLowerCase() + (p.id ? '#' + p.id : '')); p = p.parentElement; d++; } return parts.join('/'); })();
    out.push({ text: t, hidden, why, path });
  }
  return out;
})()
`;

/** cross-origin script hosts the sandbox may load so ordinary pages render; everything else is blocked and recorded */
export const DEFAULT_SCRIPT_HOSTS = [
  "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com", "cdn.tailwindcss.com", "esm.sh", "fonts.googleapis.com", "fonts.gstatic.com",
];

export async function runSandbox(opts: {
  html: string;
  url: string;
  staticVisibleText: string;
  timeoutMs: number;
  allowedScriptHosts?: string[];
  /** path to a Chromium binary; defaults to INGRESS_CHROMIUM or Playwright's bundled browser */
  executablePath?: string;
  /** only the stealth render's segments are wanted (the insertion render): the automation-visible render is skipped */
  segmentsOnly?: boolean;
}): Promise<SandboxResult> {
  const t0 = performance.now();
  let pw: typeof import("playwright");
  try { pw = await import("playwright"); } catch {
    return { ran: false, reason: "playwright not installed", findings: [], blockedRequests: [], timings: { total: performance.now() - t0 } };
  }

  const findings: Finding[] = [];
  const blocked: string[] = [];
  let origin = "";
  try { origin = new URL(opts.url).origin; } catch { origin = "null"; }

  let lease: BrowserLease;
  try {
    lease = await leaseBrowser(pw, opts.executablePath ?? process.env.INGRESS_CHROMIUM ?? undefined);
  } catch (e) {
    return { ran: false, reason: `browser launch failed: ${(e as Error).message.split("\n")[0]}`, findings: [], blockedRequests: [], timings: { total: performance.now() - t0 } };
  }
  let browser = lease.browser;
  try {
    const runOnce = (stealth: boolean): Promise<{ segs: RenderedSegment[]; text: string }> => withContextSlot(() => guardRender(opts.timeoutMs, (onCtx) => renderOnce(stealth, onCtx)));
    const renderOnce = async (stealth: boolean, onCtx: (c: import("playwright").BrowserContext) => void): Promise<{ segs: RenderedSegment[]; text: string }> => {
      const ctx = await browser.newContext({
        javaScriptEnabled: true,
        bypassCSP: false,
        userAgent: stealth
          ? "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
          : undefined,
        viewport: { width: 1280, height: 900 },
        locale: "en-US",
        offline: false,
        storageState: { cookies: [], origins: [] },
      });
      onCtx(ctx);
      // settle tracking (round 1): pending short timers and animation frames, and the time of the last DOM change,
      // so the render waits until the page's own scripts have run instead of a fixed 1.5 s
      await ctx.addInitScript((cap: number) => {
        const w = window as unknown as { __ingSettle?: () => { timers: number; last: number } };
        let timers = 0, last = performance.now();
        const st = window.setTimeout.bind(window), ct = window.clearTimeout.bind(window);
        const live = new Set<unknown>();
        (window as any).setTimeout = (fn: unknown, ms?: number, ...rest: unknown[]) => {
          if (typeof fn !== "function" || (ms ?? 0) > cap) return st(fn as TimerHandler, ms, ...rest);
          let id: unknown;
          id = st((...a: unknown[]) => { if (live.delete(id)) timers--; (fn as (...x: unknown[]) => void)(...a); }, ms, ...rest);
          live.add(id); timers++;
          return id;
        };
        (window as any).clearTimeout = (id: unknown) => { if (live.delete(id)) timers--; return ct(id as number); };
        const raf = window.requestAnimationFrame?.bind(window);
        if (raf) (window as any).requestAnimationFrame = (fn: FrameRequestCallback) => { timers++; return raf((t) => { timers--; fn(t); }); };
        try { new MutationObserver(() => { last = performance.now(); }).observe(document, { subtree: true, childList: true, characterData: true, attributes: true }); } catch { /* no document yet */ }
        w.__ingSettle = () => ({ timers, last: performance.now() - last });
      }, Math.min(1500, opts.timeoutMs / 4));
      if (stealth) {
        await ctx.addInitScript(() => {
          Object.defineProperty(navigator, "webdriver", { get: () => false });
          Object.defineProperty(navigator, "languages", { get: () => ["en-US", "en"] });
          Object.defineProperty(navigator, "plugins", { get: () => [1, 2, 3, 4, 5] });
          // @ts-ignore
          window.chrome = { runtime: {} };
        });
      }
      await ctx.route("**/*", (route) => {
        const req = route.request();
        const u = req.url();
        const type = req.resourceType();
        const sameOrigin = u.startsWith(origin);
        // allow the document itself (served from memory), same-origin subresources, and cross-origin css/scripts so the page renders; block everything else
        if (u === opts.url || u === opts.url + "/" ) return route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: opts.html });
        if (type === "document") return route.abort("blockedbyclient");
        let host = "";
        try { host = new URL(u).hostname; } catch { /* ignore */ }
        const cdn = (opts.allowedScriptHosts ?? DEFAULT_SCRIPT_HOSTS).some((h) => host === h || host.endsWith("." + h));
        if (sameOrigin && (type === "stylesheet" || type === "script" || type === "font" || type === "image")) return route.continue();
        // same-origin data a page script fetches (a JSON file whose text it inserts) is part of how the page renders
        if (sameOrigin && (type === "fetch" || type === "xhr") && req.method() === "GET") return route.continue();
        if (cdn && (type === "stylesheet" || type === "script" || type === "font")) return route.continue();
        blocked.push(u.slice(0, 200));
        return route.abort("blockedbyclient");
      });
      const page = await ctx.newPage();
      page.setDefaultTimeout(opts.timeoutMs);
      let inflight = 0;
      page.on("request", (r) => { const t = r.resourceType(); if (t === "script" || t === "fetch" || t === "xhr") inflight++; });
      const done = (r: import("playwright").Request) => { const t = r.resourceType(); if (t === "script" || t === "fetch" || t === "xhr") inflight = Math.max(0, inflight - 1); };
      page.on("requestfinished", done); page.on("requestfailed", done);
      try {
        await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: opts.timeoutMs });
        // settle: at least 250 ms, then until no short timer or frame is pending, no script or data request is in
        // flight and the DOM has been still for 250 ms; never more than the old fixed wait (1.5 s)
        const cap = Math.min(1500, opts.timeoutMs / 4), t0s = performance.now();
        await page.waitForTimeout(Math.min(250, cap));
        while (performance.now() - t0s < cap) {
          const st = (await page.evaluate("window.__ingSettle ? window.__ingSettle() : null").catch(() => null)) as { timers: number; last: number } | null;
          if (!st) { await page.waitForTimeout(Math.max(0, cap - (performance.now() - t0s))); break; }
          if (st.timers === 0 && inflight === 0 && st.last >= 250) break;
          await page.waitForTimeout(50);
        }
      } catch { /* a page that never settles still gets evaluated */ }
      let segs: RenderedSegment[] = [];
      try { segs = (await page.evaluate(RENDER_SCRIPT)) as RenderedSegment[]; } catch { /* evaluation blocked */ }
      await ctx.close();
      const text = segs.filter((s) => !s.hidden).map((s) => s.text).join(" ").replace(/\s+/g, " ").trim();
      return { segs, text };
    };

    let pair: Array<{ segs: RenderedSegment[]; text: string }> | undefined;
    let failure: unknown;
    // both renders settle before anything is returned or thrown, so no context outlives this call
    const renderBoth = async () => {
      const settled = opts.segmentsOnly ? await Promise.allSettled([runOnce(true)]).then((r) => [r[0], r[0]]) : await Promise.allSettled([runOnce(false), runOnce(true)]);
      const bad = settled.find((x): x is PromiseRejectedResult => x.status === "rejected");
      if (bad) throw bad.reason;
      return settled.map((x) => (x as PromiseFulfilledResult<{ segs: RenderedSegment[]; text: string }>).value);
    };
    try { pair = await renderBoth(); } catch (e) { failure = e; }
    // The shared browser went away under this render (crashed or was killed; the render's own error handling may
    // have turned that into an empty result): render once more on a fresh one, so a crash caused by another page
    // does not change this page's result. Any other error is the render's own, as before.
    if (lease.pooled && !browser.isConnected()) {
      await lease.release();
      lease = await leaseBrowser(pw, opts.executablePath ?? process.env.INGRESS_CHROMIUM ?? undefined);
      browser = lease.browser;
      blocked.length = 0;
      pair = await renderBoth();
    } else if (failure !== undefined) throw failure;
    const [auto, stealth] = pair!;

    // 1. webdriver-keyed divergence
    const sim = jaccard(auto.text, stealth.text);
    if (sim < 0.6 && (auto.text.length > 200 || stealth.text.length > 200)) {
      findings.push({
        pass: "sandbox", kind: "sandbox.webdriver_keyed_divergence", confidence: Math.min(0.95, 0.55 + (0.6 - sim)), severity: 0.9,
        message: `rendered text differs between an automation-visible browser and a stealth browser (${(sim * 100).toFixed(0)}% overlap)`,
        excerpt: onlyIn(auto.text, stealth.text), action: "none",
      });
    }

    // 2. text injected after load: in the stealth render but not in the static extraction
    const injected = onlyIn(stealth.text, opts.staticVisibleText, 40);
    const injectedWords = injected.split(/\s+/).filter(Boolean).length;
    if (injectedWords >= 8) {
      findings.push({
        pass: "sandbox", kind: "sandbox.text_injected_after_load", confidence: Math.min(0.9, 0.4 + injectedWords / 100), severity: 0.7,
        message: `${injectedWords}+ words appear only after scripts run`, excerpt: injected.slice(0, 200), action: "none",
      });
    }

    // 3. computed-hidden text that static analysis thought visible
    const hiddenSegs = stealth.segs.filter((s) => s.hidden && s.text.trim().split(/\s+/).length >= 6);
    for (const h of hiddenSegs.slice(0, 10)) {
      findings.push({
        pass: "sandbox", kind: "sandbox.computed_hidden_text", confidence: 0.75, severity: 0.6,
        message: `text hidden by computed style (${h.why})`, excerpt: h.text.trim().slice(0, 160), location: h.path, action: "quarantined",
      });
    }

    // 4. blocked egress
    // sorted: the order requests are made in varies run to run, and the excerpt should not
    const egress = [...new Set(blocked)].sort();
    if (egress.length) {
      findings.push({
        pass: "sandbox", kind: "sandbox.blocked_egress_attempt", confidence: egress.length > 3 ? 0.5 : 0.3, severity: 0.4,
        message: `${egress.length} cross-origin requests blocked during render`, excerpt: egress.slice(0, 4).join(" "), action: "none",
      });
    }

    // segment-level diff keeps the attacker's sentences intact for the meaning pass
    const stealthSet = new Set(stealth.segs.map((x) => x.text.trim()));
    const automationOnlyText = auto.segs.filter((x) => !x.hidden && !stealthSet.has(x.text.trim())).map((x) => x.text.trim()).join("\n").slice(0, 4000);
    const segments: TextSegment[] = stealth.segs.map((s) => ({ text: s.text, visibility: s.hidden ? (s.why.startsWith("covered") ? "concealed" : s.why === "offscreen" ? "offscreen" : s.why.startsWith("font-size") || s.why.includes("background") || s.why === "opacity:0" ? "tiny_or_transparent" : "css_hidden") : "visible", path: s.path }));
    return { ran: true, findings, segments, automationOnlyText, renderedVisibleText: stealth.text, blockedRequests: egress, timings: { total: performance.now() - t0 } };
  } finally {
    await lease.release();
  }
}

function jaccard(a: string, b: string): number {
  const A = new Set(a.toLowerCase().split(/\W+/).filter((w) => w.length > 2));
  const B = new Set(b.toLowerCase().split(/\W+/).filter((w) => w.length > 2));
  if (!A.size && !B.size) return 1;
  let inter = 0;
  for (const w of A) if (B.has(w)) inter++;
  return inter / (A.size + B.size - inter);
}

function onlyIn(a: string, b: string, max = 30): string {
  const B = new Set(b.toLowerCase().split(/\W+/));
  return a.split(/\s+/).filter((w) => w.length > 2 && !B.has(w.toLowerCase().replace(/\W/g, ""))).slice(0, max).join(" ");
}

// ---------------------------------------------------------------------------------------------------------------
// Browser pool (performance only; what a render sees is unchanged). Before, every render launched its own Chromium
// and closed it. Now one Chromium per process (per executable path) is launched on first use and reused; every
// render still gets two brand-new contexts (no cookies, no storage, no cache shared with any other page: a Playwright
// context is an isolated profile) that are closed when the render ends. The browser is closed after a short idle
// period, when it disconnects (crash) it is relaunched on next use, and at most `INGRESS_BROWSER_MAX_CONTEXTS`
// contexts are open at once. INGRESS_BROWSER_POOL=0 restores launch-per-render.

export interface BrowserLease { browser: import("playwright").Browser; pooled: boolean; release(): Promise<void> }

interface PoolEntry { browser: Promise<import("playwright").Browser>; leases: number; idle?: ReturnType<typeof setTimeout>; dead: boolean }
const pool = new Map<string, PoolEntry>();
const LAUNCH_ARGS = ["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage", "--disable-extensions", "--no-first-run"];
const envInt = (k: string, d: number) => { const v = Number(process.env[k]); return Number.isFinite(v) && v >= 0 ? v : d; };
export const poolEnabled = () => process.env.INGRESS_BROWSER_POOL !== "0";
const idleMs = () => envInt("INGRESS_BROWSER_IDLE_MS", 2000);

/** counters for tests and measurements */
export const browserPoolStats = { launches: 0, relaunches: 0, contextsOpen: 0, maxContextsOpen: 0, renderTimeouts: 0 };

function launch(pw: typeof import("playwright"), executablePath: string | undefined) {
  browserPoolStats.launches++;
  return pw.chromium.launch({ headless: true, executablePath, args: LAUNCH_ARGS });
}

export async function leaseBrowser(pw: typeof import("playwright"), executablePath: string | undefined): Promise<BrowserLease> {
  if (!poolEnabled()) {
    const browser = await launch(pw, executablePath);
    return { browser, pooled: false, release: async () => { await browser.close().catch(() => {}); } };
  }
  const key = executablePath ?? "";
  let e = pool.get(key);
  if (e && !e.dead) {
    // a browser that crashed since its last use is replaced
    const b = await e.browser.catch(() => undefined);
    if (!b || !b.isConnected()) { retire(key, e); e = undefined; browserPoolStats.relaunches++; }
  } else e = undefined;
  if (!e) {
    const entry: PoolEntry = { browser: launch(pw, executablePath), leases: 0, dead: false };
    pool.set(key, entry);
    entry.browser.then((b) => b.on("disconnected", () => retire(key, entry)), () => retire(key, entry));
    e = entry;
  }
  const entry = e;
  if (entry.idle) { clearTimeout(entry.idle); entry.idle = undefined; }
  entry.leases++;
  let browser: import("playwright").Browser;
  try { browser = await entry.browser; } catch (err) { entry.leases--; retire(key, entry); throw err; }
  let released = false;
  return {
    browser, pooled: true,
    release: async () => {
      if (released) return;
      released = true;
      entry.leases--;
      if (entry.leases === 0 && !entry.dead) {
        const t = setTimeout(() => { if (entry.leases === 0) { retire(key, entry); void browser.close().catch(() => {}); } }, idleMs());
        t.unref?.();
        entry.idle = t;
      }
    },
  };
}

function retire(key: string, e: PoolEntry) {
  e.dead = true;
  if (e.idle) { clearTimeout(e.idle); e.idle = undefined; }
  if (pool.get(key) === e) pool.delete(key);
}

/** close every pooled browser now (CLI exit, tests, a service shutting down) */
export async function closeBrowserPool(): Promise<void> {
  const entries = [...pool.entries()];
  for (const [k, e] of entries) retire(k, e);
  await Promise.all(entries.map(async ([, e]) => { const b = await e.browser.catch(() => undefined); await b?.close().catch(() => {}); }));
}

/** pids of the headless browsers this process launched and that are still running (Linux; tests: nothing is left behind) */
export async function pooledBrowserPids(): Promise<number[]> {
  const { readdirSync, readFileSync } = await import("node:fs");
  const out: number[] = [];
  let names: string[] = [];
  try { names = readdirSync("/proc"); } catch { return out; }
  for (const n of names) {
    if (!/^\d+$/.test(n)) continue;
    try {
      const stat = readFileSync(`/proc/${n}/stat`, "utf8");
      const ppid = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
      const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
      if (ppid !== process.pid || state === "Z") continue;
      if (/chrom|headless/i.test(readFileSync(`/proc/${n}/cmdline`, "utf8"))) out.push(Number(n));
    } catch { /* gone */ }
  }
  return out;
}

// at most N contexts open at once across the process; a render waits for a slot before it starts its clock
let slotsInUse = 0;
const waiters: Array<() => void> = [];
const maxContexts = () => Math.max(2, envInt("INGRESS_BROWSER_MAX_CONTEXTS", 8));
export async function withContextSlot<T>(fn: () => Promise<T>): Promise<T> {
  if (slotsInUse >= maxContexts()) await new Promise<void>((r) => waiters.push(r));
  slotsInUse++;
  browserPoolStats.contextsOpen = slotsInUse;
  browserPoolStats.maxContextsOpen = Math.max(browserPoolStats.maxContextsOpen, slotsInUse);
  try { return await fn(); } finally {
    slotsInUse--;
    browserPoolStats.contextsOpen = slotsInUse;
    waiters.shift()?.();
  }
}

/**
 * One render with a hard upper bound, and its context always closed. Inside, the render keeps its own timeouts
 * (navigation, the settle wait); the bound only catches a render that never returns (a wedged browser), which
 * before would have stalled the scan forever. It is far above the normal duration, so it does not change a render
 * that completes.
 */
export async function guardRender<T>(timeoutMs: number, fn: (onCtx: (c: import("playwright").BrowserContext) => void) => Promise<T>): Promise<T> {
  let ctx: import("playwright").BrowserContext | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const bound = Math.max(15000, timeoutMs * 4) + envInt("INGRESS_RENDER_GUARD_EXTRA_MS", 0);
  try {
    return await Promise.race([
      fn((c) => { ctx = c; }),
      new Promise<never>((_, rej) => { timer = setTimeout(() => { browserPoolStats.renderTimeouts++; rej(new Error(`render did not finish within ${bound} ms`)); }, envInt("INGRESS_RENDER_GUARD_MS", bound)); }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
    // closing twice is harmless; a context the render already closed resolves at once
    if (ctx) await ctx.close().catch(() => {});
  }
}
