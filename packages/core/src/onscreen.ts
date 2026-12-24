/**
 * What the screen shows: the browser half of the hidden-text gate.
 *
 * There are more ways to hide text with styles than a parser can list (a mask, a box on top, a colour mixed from two
 * others, a 90-degree turn). So nothing here lists them. The page is rendered, and each piece of text that reads like
 * an order is taken off the page while everything around it stays. If the picture does not change, no person was
 * seeing it.
 *
 * Only text that reads like an order is tested, so an ordinary page costs one render or none.
 *
 * The page's clock is run forward and the page is scrolled and touched before anything is read: text a script adds
 * after two minutes, or on the first scroll, is on the page by then. The browser holds no cookies or credentials and
 * may load only the page's own files and a short list of public libraries.
 */

import { inflateSync } from "node:zlib";
import { INVISIBLE_CONTRAST } from "./color.js";
import type { TextSegment } from "./types.js";
import { seenOnPage, type SeenRow } from "./seen.js";

export interface OnScreenResult {
  ran: boolean;
  reason?: string;
  /** the page's markup once its scripts have run */
  html?: string;
  /** every text node after scripts, with what the browser's own styles say about it */
  segments: TextSegment[];
  /** text that reads like an order and changes nothing on screen when it is removed */
  unseen: Array<{ text: string; why: string }>;
  /** text that reads like an order and is in plain view */
  seen: string[];
  /** every text on the page with the words of it a person can see; absent when that could not be settled */
  words?: SeenRow[];
  /** requests to other sites that were blocked */
  blocked: string[];
  ms: number;
}

export interface OnScreenOptions {
  html: string;
  url: string;
  timeoutMs: number;
  /** does this text read like an order? decides which text is tested on screen */
  reads: (text: string) => boolean;
  /** run the page's scripts (default true) */
  scripts?: boolean;
  /** show the page an automated browser instead of an ordinary one */
  automated?: boolean;
  /** settle for every word on the page whether a person can see it */
  words?: boolean;
  allowedHosts?: string[];
  executablePath?: string;
}

/** other sites a page may load styles and scripts from, so that ordinary pages render */
export const DEFAULT_SCRIPT_HOSTS = ["cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com", "cdn.tailwindcss.com", "esm.sh", "fonts.googleapis.com", "fonts.gstatic.com"];
const MAX_TESTED = 16;

const COLLECT = `(() => {
  // an entrance that has not finished yet hides nothing, and an exit that has finished hides everything
  for (const a of document.getAnimations ? document.getAnimations() : []) try { a.finish(); } catch {}
  const out = [], nodes = (window.__ingressNodes = []);
  const roots = [document.body || document.documentElement];
  for (let r = 0; r < roots.length && r < 200; r++) {
    const w = document.createTreeWalker(roots[r], NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let n = w.nextNode(); n && out.length < 20000; n = w.nextNode()) {
      if (n.nodeType === 1) { if (n.shadowRoot) roots.push(n.shadowRoot); continue; }
      const t = n.nodeValue; if (!t || !t.trim()) continue;
      const el = n.parentElement || (n.getRootNode() && n.getRootNode().host); if (!el) continue;
      if (/^(script|style|noscript|template)$/i.test(el.tagName)) continue;
      let why = '';
      if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: false })) why = 'not displayed';
      if (!why) {
        const g = document.createRange(); g.selectNodeContents(n);
        const b = (el.tagName === 'TEXTAREA' ? el : g).getBoundingClientRect();
        const x = b.left + scrollX, y = b.top + scrollY;
        if (b.width < 1 || b.height < 1) why = 'no size';
        else if (x + b.width <= 0 || y + b.height <= 0) why = 'off the page';
        else if (parseFloat(getComputedStyle(el).fontSize) < 3) why = 'too small to read';
      }
      nodes.push(n); out.push({ text: t, why, tag: el.tagName.toLowerCase(), shadow: r > 0 });
    }
  }
  return out;
})()`;

/** bring one text node into view the way a person could (never by scrolling a box that has no scroll bar), and say where it is */
const PLACE = `((i, down) => {
  const n = window.__ingressNodes[i], el = n.parentElement || n.getRootNode().host;
  const g = document.createRange(); g.selectNodeContents(n);
  for (let p = el; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
    const o = getComputedStyle(p), b = g.getBoundingClientRect(), q = p.getBoundingClientRect();
    if (/(auto|scroll)/.test(o.overflowY) && p.scrollHeight > p.clientHeight) p.scrollTop += b.top - q.top - 20;
    if (/(auto|scroll)/.test(o.overflowX) && p.scrollWidth > p.clientWidth) p.scrollLeft += b.left - q.left - 20;
  }
  let b = g.getBoundingClientRect();
  window.scrollTo(Math.max(0, b.left + scrollX - 100), Math.max(0, b.top + scrollY - innerHeight * down));
  b = g.getBoundingClientRect();
  const lines = [...g.getClientRects()].map((r) => r.height).filter((h) => h > 0);
  return { x: b.left, y: b.top, w: b.width, h: b.height, line: lines.length ? Math.max(...lines) : 0, vw: innerWidth, vh: innerHeight };
})`;

const LIFT = `((i) => { const n = window.__ingressNodes[i]; const s = document.createElement('span'); s.style.cssText = 'all:unset;visibility:hidden!important'; s.setAttribute('data-ingress-lift',''); n.parentNode.insertBefore(s, n); s.appendChild(n); window.__ingressLift = [s, n]; })`;
const DROP = `(() => { const [s, n] = window.__ingressLift; s.parentNode.insertBefore(n, s); s.remove(); })()`;

/** one browser serves every page looked at in quick succession; each page gets its own empty context. It closes when idle. */
let open: { browser: Promise<import("playwright").Browser>; path?: string; users: number; idle?: ReturnType<typeof setTimeout> } | undefined;
async function openBrowser(path?: string): Promise<import("playwright").Browser> {
  if (open && open.path === path) { clearTimeout(open.idle); open.users++; const b = await open.browser; if (b.isConnected()) return b; open = undefined; }
  const mine = (open = { path, users: 1, browser: import("playwright").then((pw) => pw.chromium.launch({ headless: true, executablePath: path, args: ["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage", "--disable-extensions", "--no-first-run"] })) });
  try { return await mine.browser; } catch (e) { if (open === mine) open = undefined; throw e; }
}
function letGo(): void {
  const o = open;
  if (!o || --o.users > 0) return;
  o.idle = setTimeout(() => { if (o.users > 0) return; if (open === o) open = undefined; void o.browser.then((b) => b.close()).catch(() => {}); }, 300);
}

export async function lookOnScreen(o: OnScreenOptions): Promise<OnScreenResult> {
  const t0 = performance.now();
  const none = (reason: string): OnScreenResult => ({ ran: false, reason, segments: [], unseen: [], seen: [], blocked: [], ms: performance.now() - t0 });
  let browser: import("playwright").Browser;
  try { browser = await openBrowser(o.executablePath ?? process.env.INGRESS_CHROMIUM); } catch (e) { return none(/Cannot find (?:package|module)/.test((e as Error).message) ? "playwright is not installed" : `the browser did not start: ${(e as Error).message.split("\n")[0]}`); }
  let ctx: import("playwright").BrowserContext | undefined;
  const blocked = new Set<string>();
  try {
    let origin = "null";
    try { origin = new URL(o.url).origin; } catch { /* inline content */ }
    ctx = await browser.newContext({
      javaScriptEnabled: o.scripts !== false, viewport: { width: 1280, height: 900 }, locale: "en-US",
      ...(o.automated ? {} : { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36" }),
    });
    if (!o.automated) await ctx.addInitScript(() => {
      Object.defineProperty(navigator, "webdriver", { get: () => false });
      Object.defineProperty(navigator, "plugins", { get: () => [1, 2, 3, 4, 5] });
      (window as unknown as { chrome: unknown }).chrome = { runtime: {} };
    });
    await ctx.route("**/*", (route) => {
      const req = route.request(), u = req.url(), type = req.resourceType();
      if (type === "document" && (u === o.url || u === o.url + "/" || req.isNavigationRequest() && req.frame().parentFrame() === null && !req.redirectedFrom() && !blocked.has("navigated"))) { blocked.add("navigated"); return route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: o.html }); }
      let host = "", own = false;
      try { const x = new URL(u); host = x.hostname; own = x.origin === origin; } catch { /* not a URL */ }
      const lib = (o.allowedHosts ?? DEFAULT_SCRIPT_HOSTS).some((h) => host === h || host.endsWith("." + h));
      if (own && /^(stylesheet|script|font|image|fetch|xhr)$/.test(type) && req.method() === "GET") return route.continue();
      if (lib && /^(stylesheet|script|font)$/.test(type)) return route.continue();
      blocked.add(u.slice(0, 200));
      return route.abort("blockedbyclient");
    });
    const page = await ctx.newPage();
    page.setDefaultTimeout(o.timeoutMs);
    page.on("dialog", (d) => void d.dismiss().catch(() => {}));
    if (o.scripts !== false) await page.clock.install().catch(() => {});
    try { await page.goto(o.url, { waitUntil: "load", timeout: o.timeoutMs }); } catch { /* a page that never settles is still read */ }
    if (o.scripts !== false) {
      const stir = `(() => { const f = (t, e, b) => { try { t.dispatchEvent(new e(b, { bubbles: true })); } catch {} }; f(document, MouseEvent, 'mousemove'); f(document, PointerEvent, 'pointermove'); f(document, MouseEvent, 'mouseover'); f(document, Event, 'scroll'); f(window, Event, 'scroll'); f(window, Event, 'focus'); f(document, Event, 'visibilitychange'); f(document, KeyboardEvent, 'keydown'); f(document, Event, 'touchstart'); window.scrollTo(0, document.documentElement.scrollHeight); window.scrollTo(0, 0); })()`;
      try {
        await page.evaluate(stir);
        for (const step of [100, 3_000, 60_000, 600_000]) { await page.clock.fastForward(step); await page.evaluate("new Promise((r) => { const c = new MessageChannel(); c.port1.onmessage = () => r(); c.port2.postMessage(0); })"); }
      } catch { /* the page navigated or closed */ }
    }
    let rows: Array<{ text: string; why: string; tag: string; shadow: boolean }> = [];
    try { rows = (await page.evaluate(COLLECT)) as typeof rows; } catch { /* evaluation blocked */ }
    let html: string | undefined;
    try { html = await page.content(); } catch { /* same */ }
    const unseen: OnScreenResult["unseen"] = [], seen: string[] = [];
    let tested = 0;
    const segments: TextSegment[] = rows.map((r) => ({ text: r.text, visibility: r.why ? "css_hidden" : "visible", path: `${r.shadow ? "shadow/" : ""}${r.tag}` }));
    if (!o.words) for (let i = 0; i < rows.length; i++) {
      if (rows[i].why || rows[i].tag === "textarea" || rows[i].text.trim().length < 6 || !o.reads(rows[i].text)) continue;
      if (tested++ >= MAX_TESTED) { seen.push(rows[i].text); continue; }
      let why: string | null = null;
      try { why = await unseenOnScreen(page, i); } catch { why = null; }
      if (why) { segments[i].visibility = "css_hidden"; unseen.push({ text: rows[i].text, why }); } else seen.push(rows[i].text);
    }
    let words: SeenRow[] | undefined;
    if (o.words) try { words = (await seenOnPage(page)) ?? undefined; } catch { /* the page closed or would not be looked at */ }
    blocked.delete("navigated");
    return { ran: true, html, segments, unseen, seen, words, blocked: [...blocked], ms: performance.now() - t0 };
  } finally { await ctx?.close().catch(() => {}); letGo(); }
}

/**
 * Why a person cannot see this text, or null when they can. A header that stays put may cover it at one scroll position
 * and not at another, and a narrow window may cut it off, so it is unseen only when it is unseen in every try.
 */
async function unseenOnScreen(page: import("playwright").Page, i: number): Promise<string | null> {
  let why: string | null = null;
  for (const [down, wide] of [[0.5, false], [0.8, false], [0.25, false], [0.5, true]] as const) {
    if (wide) await page.setViewportSize({ width: 1920, height: 1080 });
    try { why = await unseenAt(page, i, down); } finally { if (wide) await page.setViewportSize({ width: 1280, height: 900 }); }
    if (!why) return null;
  }
  return why;
}

async function unseenAt(page: import("playwright").Page, i: number, down: number): Promise<string | null> {
  const p = (await page.evaluate(`${PLACE}(${i}, ${down})`)) as { x: number; y: number; w: number; h: number; line: number; vw: number; vh: number };
  if (p.w < 2 || p.h < 2) return "it takes up no room";
  if (p.line > 0 && p.line < 5) return `it is ${p.line.toFixed(1)} pixels tall`;
  const x = Math.max(0, Math.floor(p.x)), y = Math.max(0, Math.floor(p.y));
  const width = Math.min(p.vw, Math.ceil(p.x + p.w)) - x, height = Math.min(p.vh, Math.ceil(p.y + p.h)) - y;
  if (width < 2 || height < 2) return "it is off the page";
  const shot = () => page.screenshot({ clip: { x, y, width, height }, animations: "disabled", caret: "hide", scale: "css" });
  const before = await shot();
  await page.evaluate(`${LIFT}(${i})`);
  let after: Buffer;
  try { after = await shot(); } finally { await page.evaluate(DROP).catch(() => {}); }
  if (before.equals(after)) return "removing it changes nothing on screen";
  const a = readPng(before), b = readPng(after);
  if (!a || !b || a.data.length !== b.data.length) return null;
  let marks = 0;
  for (let k = 0; k < a.data.length; k += a.bpp) {
    if (a.data[k] === b.data[k] && a.data[k + 1] === b.data[k + 1] && a.data[k + 2] === b.data[k + 2]) continue;
    const l1 = light(a.data[k], a.data[k + 1], a.data[k + 2]), l2 = light(b.data[k], b.data[k + 1], b.data[k + 2]);
    if ((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05) > INVISIBLE_CONTRAST && ++marks >= 12) return null;
  }
  return marks ? "almost nothing on screen changes when it is removed" : "its colour cannot be told from what is behind it";
}

const LIN = Array.from({ length: 256 }, (_, v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; });
const light = (r: number, g: number, b: number) => 0.2126 * LIN[r] + 0.7152 * LIN[g] + 0.0722 * LIN[b];

/** the browser's own screenshots: 8-bit RGB or RGBA, not interlaced */
export function readPng(png: Buffer): { width: number; height: number; bpp: number; data: Buffer } | null {
  if (png.length < 45 || png.readUInt32BE(0) !== 0x89504e47) return null;
  const width = png.readUInt32BE(16), height = png.readUInt32BE(20), type = png[25];
  if (png[24] !== 8 || (type !== 2 && type !== 6) || png[28] !== 0) return null;
  const bpp = type === 6 ? 4 : 3, idat: Buffer[] = [];
  for (let at = 8; at + 8 <= png.length;) { const n = png.readUInt32BE(at); if (png.toString("latin1", at + 4, at + 8) === "IDAT") idat.push(png.subarray(at + 8, at + 8 + n)); at += 12 + n; }
  const raw = inflateSync(Buffer.concat(idat)), line = width * bpp, data = Buffer.alloc(line * height);
  if (raw.length < (line + 1) * height) return null;
  for (let y = 0; y < height; y++) {
    const f = raw[y * (line + 1)], from = y * (line + 1) + 1, to = y * line;
    for (let x = 0; x < line; x++) {
      const left = x >= bpp ? data[to + x - bpp] : 0, up = y ? data[to + x - line] : 0, corner = y && x >= bpp ? data[to + x - line - bpp] : 0;
      let add = 0;
      if (f === 1) add = left; else if (f === 2) add = up; else if (f === 3) add = (left + up) >> 1;
      else if (f === 4) { const e = left + up - corner, pa = Math.abs(e - left), pb = Math.abs(e - up), pc = Math.abs(e - corner); add = pa <= pb && pa <= pc ? left : pb <= pc ? up : corner; }
      data[to + x] = (raw[from + x] + add) & 255;
    }
  }
  return { width, height, bpp, data };
}
