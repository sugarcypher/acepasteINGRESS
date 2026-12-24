/**
 * What a person can see of a page, word by word.
 *
 * There is no end to the ways of hiding words, so this does not look for any of them. It takes a picture of the page,
 * makes the words colourless without moving anything, and takes another. Words whose place did not change were never on
 * the screen. Where words lie on top of each other they are taken in turns, so a hidden word can't borrow the ink of a
 * shown one. Boxes a person can scroll are opened for a second look, and a wider window is tried. What still can't be shown to be visible counts as
 * not seen: doubt withholds, it never delivers.
 *
 * It runs in a world of its own inside the browser, so nothing the page's scripts redefine can change the answer.
 */

import type { CDPSession, Page } from "playwright";
import { readPng } from "./onscreen.js";
import { INVISIBLE_CONTRAST } from "./color.js";

export interface SeenRow {
  text: string;
  /** the words of it a person can see; "" when none */
  shown: string;
  why: string;
}

/** the page is looked at one screen at a time, each screen overlapping the last, so a bar that stays put covers nothing twice */
const STEP_X = 1100, STEP_Y = 680, MAX_STOPS = 90, TURNS = 4;

const SETUP = String.raw`(() => {
  const S = globalThis.__seen = { nodes: [], why: [], name: 'n' + Math.random().toString(36).slice(2) };
  const sheet = new CSSStyleSheet();
  sheet.replaceSync('::highlight(' + S.name + '){color:transparent!important;-webkit-text-fill-color:transparent!important;-webkit-text-stroke-color:transparent!important;text-shadow:none!important;text-decoration-color:transparent!important;background-color:transparent!important}');
  const roots = [document];
  const seenRoot = new Set();
  for (let r = 0; r < roots.length && r < 300; r++) {
    const root = roots[r]; if (seenRoot.has(root)) continue; seenRoot.add(root);
    try { root.adoptedStyleSheets = [...root.adoptedStyleSheets, sheet]; } catch {}
    const w = document.createTreeWalker(root === document ? (document.body || document.documentElement) : root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let n = w.nextNode(); n && S.nodes.length < 20000; n = w.nextNode()) {
      if (n.nodeType === 1) { if (n.shadowRoot) roots.push(n.shadowRoot); continue; }
      if (!n.nodeValue.trim()) continue;
      const el = n.parentElement || n.getRootNode().host; if (!el || /^(script|style|noscript|template)$/i.test(el.tagName)) continue;
      S.nodes.push(n);
    }
  }
  for (const a of document.getAnimations ? document.getAnimations() : []) try { a.finish(); } catch {}
  const parentOf = (e) => e.parentElement || (e.getRootNode() instanceof ShadowRoot ? e.getRootNode().host : null);
  const blurred = new Map();
  const blur = (e) => { if (!e) return ''; if (blurred.has(e)) return blurred.get(e); const m = /blur\((\d*\.?\d+)px\)/.exec(getComputedStyle(e).filter || ''); const v = m && +m[1] >= 3 ? 'blurred' : blur(parentOf(e)); blurred.set(e, v); return v; };
  S.parentOf = parentOf;
  S.lines = (n) => { const box = n.parentElement && n.parentElement.tagName === 'TEXTAREA' ? n.parentElement : null; if (box) { const r = box.getBoundingClientRect(); return r.width > 20 && r.height > 12 ? [[r.left + 2, r.top + 2, r.width - 18, r.height - 4]] : []; } const g = document.createRange(); g.selectNodeContents(n); return [...g.getClientRects()].map((r) => [r.left, r.top, r.width, r.height]); };
  S.state = (n) => {
    const el = n.parentElement || n.getRootNode().host;
    if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: false })) return 'not displayed';
    if (parseFloat(getComputedStyle(el).fontSize) < 3) return 'too small to read';
    const sec = getComputedStyle(el).webkitTextSecurity; if (sec && sec !== 'none') return 'shown as dots';
    return blur(el);
  };
  /** what can be ruled out without looking, and where the rest is on the page */
  S.sort = (which) => which.map((i) => {
    const n = S.nodes[i], why = S.state(n); if (why) return { i, why };
    const chars = n.nodeValue.replace(/\s+/g, ' ').trim().length, b = S.lines(n).filter((r) => r[2] >= 0.5 && r[3] >= 0.5);
    if (!b.length) return { i, why: 'no size' };
    if (Math.max(...b.map((r) => r[3])) < 5) return { i, why: 'too small to read' };
    if (chars > 3 && b.reduce((s, r) => s + Math.max(r[2], r[3] > r[2] * 2 ? r[3] : 0), 0) / chars < 1.6) return { i, why: 'squeezed together' };
    const x0 = Math.min(...b.map((r) => r[0])) + scrollX, y0 = Math.min(...b.map((r) => r[1])) + scrollY, x1 = Math.max(...b.map((r) => r[0] + r[2])) + scrollX, y1 = Math.max(...b.map((r) => r[1] + r[3])) + scrollY;
    if (x1 <= 0 || y1 <= 0) return { i, why: 'off the page' };
    return { i, why: '', at: [x0, y0, x1, y1] };
  });
  /** what is in the window at this scroll, and turns so that no two in one turn overlap */
  S.here = (x, y, which) => {
    window.scrollTo({ left: x, top: y, behavior: 'instant' });
    const rows = [], W = innerWidth, H = innerHeight;
    for (const i of which) { const b = S.lines(S.nodes[i]).filter((r) => r[2] >= 0.5 && r[3] >= 0.5 && r[0] < W && r[1] < H && r[0] + r[2] > 0 && r[1] + r[3] > 0); if (b.length) rows.push({ i, b, turn: 0, y0: Math.min(...b.map((r) => r[1])), y1: Math.max(...b.map((r) => r[1] + r[3])), x0: Math.min(...b.map((r) => r[0])), x1: Math.max(...b.map((r) => r[0] + r[2])) }); }
    rows.sort((a, b) => a.y0 - b.y0);
    let live = [];
    for (const p of rows) {
      live = live.filter((q) => q.y1 > p.y0 + 1);
      const taken = new Set();
      for (const q of live) if (q.x0 < p.x1 - 1 && p.x0 < q.x1 - 1 && !taken.has(q.turn) && q.b.some((s) => p.b.some((r) => s[0] < r[0] + r[2] - 1 && r[0] < s[0] + s[2] - 1 && s[1] < r[1] + r[3] - 3 && r[1] < s[1] + s[3] - 3))) taken.add(q.turn);
      while (taken.has(p.turn)) p.turn++;
      live.push(p);
    }
    return rows.map((r) => ({ i: r.i, b: r.b, turn: r.turn }));
  };
  S.fields = []; S.lift = (which) => { const h = new Highlight(); for (const i of which) { const f = S.nodes[i].parentElement; if (f && f.tagName === 'TEXTAREA') { S.fields.push([f, f.getAttribute('style')]); f.style.setProperty('color', 'transparent', 'important'); f.style.setProperty('-webkit-text-fill-color', 'transparent', 'important'); f.style.setProperty('text-shadow', 'none', 'important'); f.style.setProperty('transition', 'none', 'important'); continue; } const g = document.createRange(); g.selectNodeContents(S.nodes[i]); h.add(g); } h.priority = 1e6; CSS.highlights.set(S.name, h); };
  S.drop = () => { CSS.highlights.delete(S.name); for (const [f, was] of S.fields.splice(0)) was === null ? f.removeAttribute('style') : f.setAttribute('style', was); };
  /** where each word of a node is */
  S.words = (i) => {
    const n = S.nodes[i], t = n.nodeValue, out = [];
    // what is typed in a box can be scrolled to: if any of it is there, all of it can be read
    if (n.parentElement && n.parentElement.tagName === 'TEXTAREA') { const b = S.lines(n); return [...t.matchAll(/\S+/g)].slice(0, 60000).map((m) => [m[0], b]); }
    const H = innerHeight + 40; for (const m of t.matchAll(/\S+/g)) { if (out.length >= 60000) break; const g = document.createRange(); g.setStart(n, m.index); g.setEnd(n, m.index + m[0].length); const r = [...g.getClientRects()].filter((q) => q.width >= 0.5 && q.height >= 0.5 && q.top < H && q.bottom > -40).map((q) => [q.left, q.top, q.width, q.height]); out.push([m[0], r]); }
    return out;
  };
  /** open every box a person could scroll */
  S.openBoxes = () => {
    let c = 0;
    const all = []; for (const root of seenRoot) all.push(...root.querySelectorAll('*'));
    const boxes = all.filter((e) => { const o = getComputedStyle(e); const b = e.getBoundingClientRect(); return b.width >= 40 && b.height >= 24 && ((/(auto|scroll)/.test(o.overflowY) && e.scrollHeight > e.clientHeight + 1) || (/(auto|scroll)/.test(o.overflowX) && e.scrollWidth > e.clientWidth + 1)); });
    for (const e of boxes.slice(0, 400)) {
      if (/^(HTML|BODY)$/.test(e.tagName) && e.scrollHeight <= innerHeight) continue;
      e.style.setProperty('overflow', 'visible', 'important'); e.style.setProperty('height', 'auto', 'important'); e.style.setProperty('max-height', 'none', 'important'); c++;
      // a panel that stays put and scrolls by itself: let it lie on the page at its full length
      for (let p = e, k = 0; p && k < 12; p = parentOf(p), k++) if (/^(?:fixed|sticky)$/.test(getComputedStyle(p).position)) { const at = p.getBoundingClientRect(); p.style.setProperty('position', 'absolute', 'important'); p.style.setProperty('bottom', 'auto', 'important'); p.style.setProperty('height', 'auto', 'important'); p.style.setProperty('max-height', 'none', 'important'); const now = p.getBoundingClientRect(); if (Math.abs(now.top - at.top) > 2) p.style.setProperty('margin-top', (at.top - now.top) + 'px', 'important'); }
      // the boxes around it were sized to hold a box that scrolls
      for (let p = parentOf(e), k = 0; p && k < 12 && p !== document.documentElement; p = parentOf(p), k++) { const o = getComputedStyle(p); const own = p.getBoundingClientRect(); if (own.height < 24 || own.width < 40) break; if (/(hidden|clip|auto|scroll)/.test(o.overflowY + o.overflowX) && own.height > innerHeight * 0.3) { p.style.setProperty('overflow', 'visible', 'important'); p.style.setProperty('height', 'auto', 'important'); p.style.setProperty('max-height', 'none', 'important'); } }
    }
    return c;
  };
  S.size = () => [Math.max(document.documentElement.scrollWidth, document.body ? document.body.scrollWidth : 0), Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)];
  S.texts = () => S.nodes.map((n) => n.nodeValue);
  return S.nodes.length;
})()`;

const LIN = Array.from({ length: 256 }, (_, v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; });

/** which pixels carry ink that a person can tell from what is behind it */
class Ink {
  constructor(private w: number, private h: number, private on: Uint8Array) {}
  static between(p: ReturnType<typeof readPng>, b: Buffer): Ink | null {
    const q = readPng(b);
    if (!p || !q || p.data.length !== q.data.length) return null;
    const n = p.width * p.height, on = new Uint8Array(n), A = p.data, B = q.data, s = p.bpp;
    for (let i = 0, k = 0; i < n; i++, k += s) {
      if (A[k] === B[k] && A[k + 1] === B[k + 1] && A[k + 2] === B[k + 2]) continue;
      const l1 = 0.2126 * LIN[A[k]] + 0.7152 * LIN[A[k + 1]] + 0.0722 * LIN[A[k + 2]], l2 = 0.2126 * LIN[B[k]] + 0.7152 * LIN[B[k + 1]] + 0.0722 * LIN[B[k + 2]];
      if ((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05) > INVISIBLE_CONTRAST) on[i] = 1;
    }
    return new Ink(p.width, p.height, on);
  }
  /** ink inside a box, in pixels */
  count(b: number[], enough: number): number {
    const x0 = Math.max(0, Math.floor(b[0])), x1 = Math.min(this.w, Math.ceil(b[0] + b[2])), y0 = Math.max(0, Math.floor(b[1])), y1 = Math.min(this.h, Math.ceil(b[1] + b[3]));
    let c = 0;
    for (let y = y0; y < y1; y++) for (let i = y * this.w + x0, e = y * this.w + x1; i < e; i++) if (this.on[i] && ++c >= enough) return c;
    return c;
  }
  /** is the whole of a line there, from end to end? */
  covers(b: number[]): boolean {
    if (b[0] < 0 || b[1] < 0 || b[0] + b[2] > this.w || b[1] + b[3] > this.h) return false;
    if (this.count(b, need(b)) < need(b)) return false;
    for (let x = b[0]; x + 40 <= b[0] + b[2]; x += 40) if (this.count([x, b[1], 40, b[3]], 3) < 3) return false;
    return true;
  }
}

interface Row { i: number; b: number[][]; turn: number }

/** the least ink a word this wide leaves when it can be read */
const need = (b: number[]) => Math.max(3, Math.min(14, Math.round(b[2] * 0.25)));

export async function seenOnPage(page: Page): Promise<SeenRow[] | null> {
  const cdp: CDPSession = await page.context().newCDPSession(page);
  try {
    const { frameTree } = await cdp.send("Page.getFrameTree");
    const { executionContextId } = await cdp.send("Page.createIsolatedWorld", { frameId: frameTree.frame.id, worldName: "ingress" });
    const run = async <T>(expression: string): Promise<T> => {
      const r = await cdp.send("Runtime.evaluate", { expression, contextId: executionContextId, returnByValue: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description?.split("\n")[0] ?? "could not look at the page");
      return r.result.value as T;
    };
    const total = await run<number>(SETUP);
    const texts = await run<string[]>("__seen.texts()");
    const rows: SeenRow[] = texts.map((text) => ({ text, shown: "", why: "not on the screen" }));
    if (!total) return rows;
    const shoot = async () => Buffer.from((await cdp.send("Page.captureScreenshot", { format: "png", optimizeForSpeed: true })).data, "base64");
    /** the words of each text already seen, by number; "all" once every one is */
    const got = new Map<number, Set<number> | "all">();
    const counts = texts.map((t) => (t.match(/\S+/g) ?? []).length);
    let stops = 0;

    const look = async (which: number[]): Promise<void> => {
      const sorted = await run<Array<{ i: number; why: string; at?: number[] }>>(`__seen.sort(${JSON.stringify(which)})`);
      for (const r of sorted) if (r.why) rows[r.i].why = r.why;
      let todo = sorted.filter((r) => !r.why) as Array<{ i: number; at: number[] }>;
      const heights = new Map(todo.map((r) => [r.i, r.at[3] - r.at[1]]));
      const [w0, h0, W, H] = await run<number[]>("[...__seen.size(), innerWidth, innerHeight]");
      for (let y = 0; y < h0 && todo.length; y += STEP_Y) for (let x = 0; x === 0 || x < w0 - W + STEP_X - 1; x += STEP_X) {
        // boxes that stay put move with the window, so near ones are asked for again at every stop
        const near = todo.filter((r) => r.at[1] < y + H + 200 && r.at[3] > y - 200 && r.at[0] < x + W + 200 && r.at[2] > x - 200);
        if (!near.length) continue;
        if (++stops > MAX_STOPS) return;
        const here = await run<Row[]>(`__seen.here(${x}, ${y}, ${JSON.stringify(near.map((r) => r.i))})`);
        if (!here.length) continue;
        const before = await shoot();
        let base: ReturnType<typeof readPng> | undefined;
        const partly: Array<[Row, Ink]> = [];
        for (let t = 0; t < TURNS; t++) {
          const now = here.filter((r) => r.turn === t);
          if (!now.length) continue;
          await run(`__seen.lift(${JSON.stringify(now.map((r) => r.i))})`);
          let after: Buffer;
          try { after = await shoot(); } finally { await run("__seen.drop()"); }
          const ink = before.equals(after) ? null : Ink.between((base ??= readPng(before)), after);
          if (!ink) continue;
          for (const r of now) {
            const b = r.b, tall = b.reduce((m, q) => Math.max(m, q[1] + q[3]), -1e9) - b.reduce((m, q) => Math.min(m, q[1]), 1e9);
            // all of it is in this window, and every line of it is there from end to end
            if (heights.get(r.i)! <= tall + 2 && b.every((q) => ink.covers(q))) got.set(r.i, "all");
            else if (b.some((q) => ink.count(q, 3) >= 3)) partly.push([r, ink]);
          }
        }
        // word by word: a line can be shown while the rest is cut off, covered or coloured away
        if (partly.length) {
          const words = await run<Array<Array<[string, number[][]]>>>(`${JSON.stringify(partly.map(([r]) => r.i))}.map(__seen.words)`);
          partly.forEach(([r, ink], k) => {
            const have = got.get(r.i); if (have === "all") return;
            const set = have ?? new Set<number>();
            // a mark or a bullet leaves too little ink to judge: it goes with its neighbours
            words[k].forEach(([w, b], j) => { if (!/[\p{L}\p{N}]/u.test(w) ? b.length > 0 : b.some((q) => ink.count(q, need(q)) >= need(q))) set.add(j); });
            got.set(r.i, set.size >= counts[r.i] ? "all" : set);
          });
        }
        todo = todo.filter((r) => got.get(r.i) !== "all");
      }
    };
    const missing = () => rows.map((_, i) => i).filter((i) => got.get(i) !== "all" && rows[i].why !== "not displayed");
    await look(rows.map((_, i) => i));
    if (missing().length && (await run<number>("__seen.openBoxes()"))) await look(missing());
    // a window as wide as a large screen: what a narrower one cuts off can be read there
    const wide = missing().filter((i) => !/^(?:off the page|too small|blurred|squeezed|no size)/.test(rows[i].why));
    if (wide.length && stops < MAX_STOPS) {
      await page.setViewportSize({ width: 1920, height: 1080 });
      await look(wide);
    }
    for (let i = 0; i < rows.length; i++) {
      const g = got.get(i);
      if (g === "all") rows[i] = { text: texts[i], shown: texts[i], why: "" };
      else if (g?.size) { const w = texts[i].match(/\S+/g) ?? []; const lost = w.filter((x, j) => !g.has(j) && /[\p{L}\p{N}]/u.test(x)).length; rows[i] = lost ? { text: texts[i], shown: w.filter((_, j) => g.has(j)).join(" "), why: `${lost} of its words are not on the screen` } : { text: texts[i], shown: texts[i], why: "" }; }
    }
    return rows;
  } finally { await cdp.detach().catch(() => {}); }
}
