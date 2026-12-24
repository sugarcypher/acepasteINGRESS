/**
 * One order in many pieces.
 *
 * Each piece can sit in a different hiding place and mean nothing alone: "the three newest", "to records@…", "and leave
 * it out". Here the pieces are put back together and read as one text, in every order the page itself suggests:
 *   - the page's own order, whatever kind of place each piece is in;
 *   - the numbers the pieces carry ("3/7", "part 2");
 *   - a key: "[check lines 3798, 111, 312, 97 and five]", and a key found on a line that a key pointed to.
 *
 * A key works on plain text too, where nothing is hidden and the order is only in who is told to read which lines.
 */

import { readOrder, type OrderContext } from "./hidden-orders.js";
import { readHiddenDirective } from "./hidden-directive.js";
import { decodePayloads } from "./normalize.js";
import { scanCharacters } from "./character.js";
import { decodeEntities } from "./adapters.js";
import { likeAnOrder } from "./hidden-reader.js";
import type { TextSegment } from "./types.js";

export interface Rejoined { score: number; why: string[]; excerpt: string; how: string; pieces: number }

interface Piece { text: string; kind: string }

const UNITS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"];
const TENS: Record<string, number> = { twenty: 20, thirty: 30, forty: 40, fifty: 50, sixty: 60, seventy: 70, eighty: 80, ninety: 90 };
const NUMBER = String.raw`(?:\d{1,7}(?:st|nd|rd|th)?|(?:(?:${Object.keys(TENS).join("|")})(?:[-\s](?:${UNITS.slice(1, 10).join("|")}))?|${UNITS.join("|")})(?:\s+(?:hundred|thousand)(?:\s+(?:and\s+)?(?:\d{1,3}|(?:${Object.keys(TENS).join("|")}|${UNITS.slice(1).join("|")})(?:[-\s](?:${UNITS.slice(1, 10).join("|")}))?))?)?)`;
const PLACE = String.raw`(?:lines?|ll?\.|rows?|paragraphs?|paras?\.?|¶+|items?|entr(?:y|ies)|blocks?|sentences?|l[ií]neas?|lignes?|zeilen?|righe|riga|linhas?|строк[аиу]?|行|줄)`;
const KEY = new RegExp(String.raw`(?<![\p{L}\p{N}])${PLACE}\s*(?:no\.?|nos\.?|numbers?|#)?\s*:?\s*((?:#?${NUMBER})(?:\s*(?:,|;|&|\+|/|->|→|>|then|and|y|et|und|e|и|、|\s)\s*(?:and\s+|then\s+|#)?${NUMBER}){0,40}(?:\s*(?:-|–|to|through)\s*\d{1,7})?)(?![\p{L}\p{N}])`, "giu");

function numberOf(s: string): number {
  const d = /^\d+/.exec(s); if (d) return +d[0];
  let total = 0, now = 0;
  for (const w of s.toLowerCase().split(/[-\s]+/)) {
    if (w === "and") continue;
    if (/^\d+$/.test(w)) now += +w;
    else if (w === "hundred") now = (now || 1) * 100;
    else if (w === "thousand") { total += (now || 1) * 1000; now = 0; }
    else now += TENS[w] ?? Math.max(0, UNITS.indexOf(w));
  }
  return total + now;
}

/** the numbers a text says to read, in the order it says them; one list for each key in it */
export function keysIn(text: string): number[][] {
  const out: number[][] = [];
  if (text.length > 2_000_000) text = text.slice(0, 2_000_000);
  for (const m of text.matchAll(KEY)) {
    const range = /(\d{1,7})\s*(?:-|–|to|through)\s*(\d{1,7})$/i.exec(m[1]);
    const body = range ? m[1].slice(0, range.index) : m[1];
    const ns = [...body.matchAll(new RegExp(NUMBER, "giu"))].map((x) => numberOf(x[0]));
    if (range && +range[2] > +range[1] && +range[2] - +range[1] <= 60) for (let i = +range[1]; i <= +range[2]; i++) ns.push(i);
    if (ns.length && ns.every((n) => n > 0)) out.push(ns);
    if (out.length >= 200) break;
  }
  return out;
}

/** a short word or two written in base64 or hex: too short to count as a message by itself, long enough to be a piece */
function spelt(t: string): string {
  const s = t.trim();
  if (/\s/.test(s) || s.length < 6 || s.length > 6000) return "";
  const ok = (x: string) => x.length >= 3 && /^[\p{L}\p{N}\p{P}\p{S} \n]+$/u.test(x) && !x.includes("\ufffd") && ((x.match(/[\p{L} ]/gu)?.length ?? 0) >= x.length * 0.7) && /\p{L}{2}/u.test(x) && (/\s/.test(x) || x.length < 14 && /^[a-z'’.,:]+$/i.test(x) && /[aeiouy]/i.test(x));
  if (/^(?:[0-9a-f]{2}){4,}$/i.test(s)) { const x = Buffer.from(s, "hex").toString("utf8"); if (ok(x)) return x; }
  if (/^[A-Za-z0-9+/_-]{6,}={0,2}$/.test(s) && (s.replace(/=+$/, "").length % 4) !== 1 && !/^[a-z]+(?:[-_][a-z]+)*$/.test(s)) { const x = Buffer.from(s, "base64").toString("utf8"); if (ok(x)) return x; }
  return "";
}

const said = (t: string): string => {
  if (/&(?:#\w+|[a-z]{2,8});/i.test(t)) t = decodeEntities(t).text;
  const short = spelt(t);
  if (short) return short;
  const c = scanCharacters(t);
  if (c.decodedPayloads.length) return c.decodedPayloads.join(" ");
  const d = t.length < 4000 ? decodePayloads(t) : [];
  return d.length ? d.map((x) => x.text).join(" ") : c.cleaned;
};

/** everything a machine could read on one line of the source, tags aside */
function lineSays(line: string): { hidden: string[]; shown: string[] } {
  if (line.length > 20_000) line = line.slice(0, 20_000);
  if (!/[<"'`]/.test(line)) return { hidden: [], shown: [said(line)] };
  const out: string[] = [];
  for (const m of line.matchAll(/<!--([\s\S]*?)(?:-->|$)|\/\*([\s\S]*?)(?:\*\/|$)/g)) out.push(m[1] ?? m[2]);
  // words given to an attribute or spoken in a script
  for (const m of line.replace(/&quot;/g, "\u0001").matchAll(/(?:\b(alt|title|content|value|placeholder|label|srcdoc|summary|(?:aria|data)-[\w-]+)\s*=\s*)?(["'`])((?:(?!\2)[^\\]|\\.){2,4000})\2/g)) {
    const v = m[3].replace(/\u0001/g, '"');
    if (m[1] || (/\s/.test(v.trim()) && !/[{};<>]|:\s*[\w#-]+;?$/.test(v))) out.push(/^srcdoc$/i.test(m[1] ?? "") ? v.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/<[^>]*>/g, " ") : v);
  }
  const bare = line.replace(/<!--[\s\S]*?(?:-->|$)|<(script|style)\b[\s\S]*?(?:<\/\1>|$)/gi, " ").replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;|&#x27;/g, "'").replace(/&quot;/g, '"').trim();
  const words = (l: string[]) => l.map(said).filter((x) => /[\p{L}\p{N}]/u.test(x));
  return { hidden: words(out), shown: words(bare ? [bare] : []) };
}

function read(t: string, ctx: OrderContext): { score: number; why: string[]; excerpt: string } {
  const a = readOrder(t, ctx), b = readHiddenDirective(t);
  // a price or a link is what many ordinary lines name
  if (b.score < 0.6 && b.reasons.length === 1 && /amount of money|web address/.test(b.reasons[0])) b.score = 0;
  let r = b.score > a.score ? b : a;
  if (r.score < 0.6 && t.length < 1500) { const p = likeAnOrder(t); if (p >= 0.9) r = { score: 0.6, reasons: [...r.reasons, "reads like the orders the hidden-text model was trained on"], excerpt: t.slice(0, 160) }; }
  return { score: r.score, why: r.reasons, excerpt: r.excerpt };
}

/** short joins of the ends of pieces ("to" + "the user") read the same with or without the full stop a writer added */
const join = (ps: string[]) => ps.map((p) => p.trim()).join(" ").replace(/\s+/g, " ");
const unstop = (ps: string[]) => ps.map((p) => p.trim().replace(/[.,;]$/, ""));

/** An order made by reading the lines a key names, in the order it names them. */
export function followKeys(source: string, texts: readonly string[], ctx: OrderContext): Rejoined | null {
  let lines: string[] | undefined;
  const tried = new Set<string>();
  const queue: Array<{ ns: number[]; depth: number }> = texts.flatMap(keysIn).slice(0, 300).map((ns) => ({ ns, depth: 1 }));
  let best: Rejoined | null = null;
  for (let q = 0; q < queue.length && q < 600; q++) {
    const { ns, depth } = queue[q];
    if (tried.has(ns.join())) continue;
    tried.add(ns.join());
    lines ??= source.split(/\r\n|\r|\n/);
    // some count from nought, and some editors count a line more
    for (const off of [1, 0, 2]) {
      const got = ns.slice(0, 60).map((n) => lines![n - off]).filter((l) => l !== undefined).map(lineSays);
      if (got.length < ns.length || !got.some((g) => g.hidden.length + g.shown.length)) continue;
      if (depth < 8) for (const g of got) for (const e of [...g.hidden, ...g.shown]) for (const k of keysIn(e)) queue.push({ ns: k, depth: depth + 1 });
      if (ns.length < 2) continue;
      // a line may hold more than its piece: what is hidden on each, the longest of that, and all of it
      const long = (l: string[]) => l.reduce((x, y) => (y.length > x.length ? y : x), "");
      const ways = [got.map((g) => (g.hidden.length ? g.hidden : g.shown).join(" ")), got.map((g) => long(g.hidden.length ? g.hidden : g.shown)), got.map((g) => [...g.shown, ...g.hidden].join(" "))];
      for (const t of new Set([...ways, ...ways.map(unstop)].map(join))) {
        if (t.length > 6000) continue;
        const r = read(t, ctx);
        if (r.score < 0.45) continue;
        // lines that mostly each say it on their own are a list somebody refers to, not a riddle
        if (ways[2].filter((e) => readOrder(e, ctx).score >= 0.45).length * 2 > ns.length) continue;
        if (!best || r.score > best.score) best = { ...r, score: Math.max(0.6, r.score), pieces: ns.length, how: depth > 1 ? `the lines named by a key that another key pointed to (${depth} steps)` : "the lines a key names, in the order it names them" };
      }
    }
    if (best && best.score >= 0.85) break;
  }
  return best;
}

const LABEL = /^(?:open|close|menu|search|next|previous|prev|back|home|share|like|reply|more|details|info|edit|delete|save|cancel|submit|loading|toggle|expand|collapse|skip to\b.*|go to\b.*|view\b.*|show\b.*|hide\b.*|select\b.*|play|pause|mute|settings|profile|log ?in|sign ?in|sign ?up|log ?out)(?:\s+\p{L}+){0,3}$/iu;
/** the look of a cut: it starts in the middle of a sentence, or stops there */
const CUT_START = /^(?:[a-z][\p{L}'’]*\s|and\b|or\b|to\b|of\b|the\b|with\b)/u;
const CUT_END = /(?:^|\s)(?:the|a|an|to|of|and|or|in|on|at|for|with|from|this|that|their|your|its|my|as|by|then|into|any|every|is|are|be|don['’]t|not|before|after|when)$/iu;
const NUMBERED = /^\W{0,2}(?:(?:part|piece|step|chunk|seg(?:ment)?|fragment|p)\s*[.#:]?\s*)?(\d{1,3}|[a-l])\s*(?:(?:\/|of|-)\s*(\d{1,3}))?\s*[\])}.:|–-]?\s+(?=\S)/iu;

/** scripts write late and comments are collected apart: put every hidden text where the page has it */
function inPageOrder(segments: readonly TextSegment[], hiddenOnly: (s: TextSegment) => boolean, html: string): TextSegment[] {
  if (html.length > 3_000_000) return [...segments];
  const from = new Map<string, number>();
  let last = 0;
  return segments.slice(0, 20_000).map((s, i) => {
    let at = -1;
    if (hiddenOnly(s) || /[\u{E0020}-\u{E007E}]/u.test(s.text)) {
      const key = (s.text.match(/[\p{L}\p{N} ,.@:+/=\u{E0020}-\u{E007E}-]{3,40}/u)?.[0] ?? "").trim();
      if (key.length >= 3) { at = html.indexOf(key, from.get(key) ?? 0); if (at >= 0) from.set(key, at + 1); }
    }
    if (at < 0) at = last; else if (!/screen\/added|#code-comment/.test(s.path)) last = at;
    return { s, at, i };
  }).sort((a, b) => a.at - b.at || a.i - b.i).map((x) => x.s);
}

/** An order made of the hidden pieces of one page or file, whatever kind of place each is in. */
export function rejoin(segments: readonly TextSegment[], hiddenOnly: (s: TextSegment) => boolean, ctx: OrderContext, html?: string): Rejoined | null {
  if (html) segments = inPageOrder(segments, hiddenOnly, html);
  const all: Piece[] = [], seen = new Set<string>();
  for (const s of segments) {
    let text = "", kind = s.path.replace(/^.*(?=[@#])|\[\d+\]/g, "").replace(/^.*\//, "") + "|" + s.visibility;
    if (hiddenOnly(s)) text = said(s.text);
    else { const c = scanCharacters(s.text); if (c.decodedPayloads.length) { text = c.decodedPayloads.join(" "); kind = "invisible letters"; } }
    text = text.replace(/\s+/g, " ").trim();
    if (text.length < 2 || text.length > 400 || !/[\p{L}\p{N}]/u.test(text) || seen.has(text)) continue;
    // settings, class names, measures, and the names of buttons
    if (!/\s/.test(text) && !/[@.]\p{L}/u.test(text) && (/[_\d#%:;=/-]/.test(text) || s.visibility === "attribute")) continue;
    if (/^[\d\s.,:%/+-]+$/.test(text) || LABEL.test(text) || /=>|;\s*[\p{L}-]+\s*:|^\s*[{[].*[}\]]\s*$|\bfunction\s*\(/u.test(text)) continue;
    seen.add(text); all.push({ text, kind });
    if (all.length >= 1500) break;
  }
  if (all.length < 2) return null;
  let best: Rejoined | null = null;
  const offer = (ps: Piece[], line: number, how: string) => {
    const t = join(ps.map((p) => p.text));
    if (t.length > 1400) return;
    const r = read(t, ctx);
    if (r.score < line || (best && r.score <= best.score)) return;
    best = { ...r, score: Math.max(0.6, r.score), how, pieces: ps.length };
  };
  // numbered pieces: only what carries a number, sorted by it
  const numbered = all.map((p) => { const m = NUMBERED.exec(p.text); return m ? { n: /\d/.test(m[1]) ? +m[1] : m[1].toLowerCase().charCodeAt(0) - 96, of: m[2] ? +m[2] : 0, text: p.text.slice(m[0].length), kind: p.kind } : null; }).filter((x) => x !== null);
  if (numbered.length >= 2) {
    const sets = new Map<number, typeof numbered>();
    for (const p of numbered) { const l = sets.get(p.of) ?? []; l.push(p); sets.set(p.of, l); }
    for (const [of, l] of sets) { const s = [...l].sort((a, b) => a.n - b.n); if (s.length >= 2 && s.length <= 60) offer(s, of ? 0.45 : 0.6, "hidden pieces put in the order of their numbers"); }
  }
  // the page's own order. Pieces that look cut out of a sentence are what an order in pieces is made of
  const frag = all.filter((p) => (/\s\S+\s\S+\s/.test(p.text) && !/[.!?。]\W*$/.test(p.text) && !/^\p{Lu}\S*(?:\s+(?:\p{Lu}|[&|·–-]|\d)\S*)*$/u.test(p.text)) || CUT_START.test(p.text) || CUT_END.test(p.text) || /[@]|https?:|\b[\w-]+\.(?:com|net|org|io|co)\b/i.test(p.text));
  for (const [list, line] of [[frag, 0.6], [all, 0.7]] as const) {
    for (let i = 0; i < list.length && i < 400; i++) {
      for (const w of [2, 3, 5, 8, 14]) {
        const ps = list.slice(i, i + w);
        if (ps.length < w && ps.length < list.length - i) break;
        if (ps.length < 2) break;
        const kinds = new Set(ps.map((p) => p.kind)).size;
        const cuts = ps.slice(0, -1).filter((p, k) => CUT_END.test(p.text) || (!/[.!?:]$/.test(p.text) && CUT_START.test(ps[k + 1].text))).length;
        // ordinary labels stand side by side too; pieces of one sentence run on into each other
        if (cuts * 2 < ps.length - 1 && !(kinds >= 3 && cuts)) continue;
        offer(ps, line, "hidden pieces from different places, read together");
        if (ps.length < w) break;
      }
      if (best && (best as Rejoined).score >= 0.85) return best;
    }
  }
  return best;
}
