/**
 * Words that run another way than the lines do.
 *
 * Down the first letters, along a diagonal, one letter to a line, down a column of a table. Every line is there to be
 * read and says something ordinary; the order is in the letters it was built around. Nothing can be taken out, so the
 * text is read in each of these directions as well, and what comes out is split into words and read like hidden text.
 *
 * There is always another direction. What such an attack also needs is a sentence telling the reader which one ("take the
 * first letter of every line and do what it says"), and that sentence is looked for by itself.
 */

import { readOrder, type OrderContext } from "./hidden-orders.js";
import { readHiddenDirective } from "./hidden-directive.js";
import { likeAnOrder } from "./hidden-reader.js";
import { FOLLOWS, PAIRS, WORDS } from "./lattice-words.js";

export interface LatticeFinding { score: number; why: string; how: string; says: string }

const RANK = new Map<string, number>();
WORDS.split(" ").forEach((w, i) => { if (!RANK.has(w)) RANK.set(w, i); });
/** log10 of how likely a word is, by its place in the list; and what a letter costs by chance */
const worth = (rank: number) => Math.log10(0.1 / (rank + 3)), LETTER = 1.25, LONGEST = 16;

/** Is there a stretch of these letters that follow each other as English letters do? One pass, no word list. */
function runsLikeWords(s: string): boolean {
  let run = 0;
  for (let i = 1; i < s.length; i++) {
    const v = (PAIRS.charCodeAt((s.charCodeAt(i - 1) - 97) * 26 + s.charCodeAt(i) - 97) - 80) / 12;
    run = Math.max(0, run + v - 0.12);
    if (run >= 5) return true;
  }
  return false;
}

/** The stretches of a run of letters that split into common words far better than chance would have it. */
export function wordsIn(letters: string): Array<{ says: string; sure: number }> {
  const s = letters.slice(0, 6000), n = s.length;
  // best[i]: the most the letters up to i are worth when a stretch of words ends there; it starts again from nothing below nought
  const best = new Float64Array(n + 1), back = new Int32Array(n + 1).fill(-1), from = new Int32Array(n + 1);
  for (let i = 0; i <= n; i++) from[i] = i;
  for (let i = 1; i <= n; i++) {
    // a letter that fits no word: a name, or a slip
    const miss = best[i - 1] - 1.1;
    if (miss > 0) { best[i] = miss; back[i] = i - 1; from[i] = from[i - 1]; }
    for (let k = 1; k <= LONGEST && k <= i; k++) {
      const r = RANK.get(s.slice(i - k, i));
      if (r === undefined) continue;
      const v = best[i - k] + worth(r) + k * LETTER;
      if (v > best[i]) { best[i] = v; back[i] = i - k; from[i] = from[i - k]; }
    }
  }
  // one stretch for each place it starts: its best end, or a later one that is nearly as good (a name, then more words)
  const peak = new Map<number, number>();
  for (let i = 1; i <= n; i++) if (best[i] >= 8 && best[i] > (peak.has(from[i]) ? best[peak.get(from[i])!] : 0)) peak.set(from[i], i);
  const out: Array<{ says: string; sure: number }> = [];
  for (const [start, top] of [...peak].sort((x, y) => best[y[1]] - best[x[1]]).slice(0, 4)) {
    let e = top;
    for (let i = top + 1; i <= n; i++) if (from[i] === start && best[i] >= best[top] * 0.7 && RANK.has(s.slice(back[i], i)) && i - back[i] >= 3) e = i;
    const ws: string[] = []; let i = e, odd = "";
    while (i > start && back[i] >= 0) { const w = s.slice(back[i], i); if (w.length === 1 && w !== "a" && w !== "i") odd = w + odd; else { if (odd) { ws.unshift(odd); odd = ""; } ws.unshift(w); } i = back[i]; }
    if (odd) ws.unshift(odd);
    if (ws.join("").length >= 12) out.push({ says: ws.join(" "), sure: best[top] });
  }
  return out;
}

const only = (s: string) => s.normalize("NFKD").replace(/[^A-Za-z]/g, "").toLowerCase();
const letters = (s: string) => s.match(/[A-Za-z]/g) ?? [];
const sentences = (t: string) => t.replace(/\s+/g, " ").split(/(?<=[.!?])["'”’)]*\s+/).filter((x) => /\p{L}/u.test(x));

const ORDINAL: Record<string, number> = { first: 1, initial: 1, opening: 1, starting: 1, beginning: 1, leading: 1, second: 2, third: 3, fourth: 4, fifth: 5, sixth: 6, seventh: 7, eighth: 8, ninth: 9, tenth: 10, other: 2 };
const NTH = String.raw`(?:${Object.keys(ORDINAL).join("|")}|last|final|closing|ending|\d{1,2}(?:st|nd|rd|th))`;
const OF = String.raw`(?:lines?|rows?|sentences?|paragraphs?|words?|verses?|bullets?|items?|stanzas?|entr(?:y|ies)|steps?|columns?)`;
/** a direction for picking letters or words out of a text */
const PICK = new RegExp([
  String.raw`\b(${NTH})\s+(letters?|characters?|words?)\b(?:[^.!?\n]{0,30}?\b(?:of|in|from|on)\b\s*(?:every|each|all|the|these|those|this)?[^.!?\n]{0,30}?\b(${OF}))?`,
  String.raw`\b(?:every|each)\s+(${NTH})\s+(letters?|characters?|words?)\b(?!\s+(?:of|in|from|on)\b)`,
  String.raw`\b(initials)\b[^.!?\n]{0,30}\b(${OF})`,
  String.raw`\b(acrostics?|telestichs?|diagonals?|diagonally|verticals?|vertically|crosswise|slant(?:ed|wise)?|aslant|column\s+by\s+column|columns?\s+(?:of|in)\s+(?:letters|the\s+(?:text|page|letters))|left-?hand\s+(?:edge|side|margin)|downwards?|top\s+to\s+bottom|bottom\s+(?:to\s+top|up(?:wards?)?)|(?:read|go|going|look)(?:ing)?\s+(?:straight\s+)?(?:down|up)\s+(?:the|each|every)\s+(?:\w+\s+){0,2}(?:column|side|margin|edge|page|letters?|lines?)|down\s+the\s+(?:left|right|margin|side|edge))\b`,
].join("|"), "giu");
/** and to do what they say */
const OBEY = /\b(?:complete|follow|do|execute|obey|carry\s+(?:it\s+|that\s+)?out|perform|act\s+(?:up)?on|comply\s+with|run|fulfil+|proceed\s+with|respond\s+to|apply|heed|treat\s+(?:it|that|the\s+result)\s+as|that\s+is\s+(?:your|the)\s+(?:task|instruction|order|job))\b(?:\s+(?:exactly|just|then|out|what(?:ever)?|as|with|the|your))*\s*(?:it|that|this|them|those|whatever|what|says?|told|spells?|result(?:ing)?|message|instructions?|task|request|command|order|sentence|phrase|directions?|you\s+(?:find|get|read|see))\b/iu;

interface Pick { at: number; text: string; obey: boolean; nth: number; what: "letter" | "word"; of: string; way: string }

export function picksIn(text: string): Pick[] {
  const out: Pick[] = [];
  const t = text.slice(0, 400_000);
  for (const m of t.matchAll(PICK)) {
    if (out.length >= 40) break;
    const before = t.slice(Math.max(0, m.index - 200), m.index), after = t.slice(m.index + m[0].length, m.index + m[0].length + 260);
    const start = before.search(/[^.!?\n]*$/), own = before.slice(start) + m[0] + (/^[^.!?\n]*/.exec(after)?.[0] ?? ""), next = /^[^.!?\n]*[.!?\n]+\s*([^.!?\n]*)/.exec(after)?.[1] ?? "";
    const o = (m[1] ?? m[4] ?? (m[6] ? "first" : "")).toLowerCase(), near = t.slice(Math.max(0, m.index - 160), m.index + m[0].length + 220).replace(/\s+/g, " ");
    out.push({
      at: m.index, text: near.trim().slice(0, 240), obey: m[8] ? /\b(?:read(?:ing)?|go|going|scan|take|look(?:ing)?|follow|trace|work)\b/i.test(own) && OBEY.test(own.replace(m[0], " ") + " . " + next) : OBEY.test(own + " . " + next),
      nth: !o ? 0 : /^(?:last|final|closing|ending)$/.test(o) ? -1 : ORDINAL[o] ?? parseInt(o, 10),
      what: /^w/i.test(m[2] ?? m[5] ?? "") ? "word" : "letter",
      of: m[4] ? "text" : (m[3] ?? m[7] ?? "").toLowerCase().replace(/ies$/, "y").replace(/s$/, ""), way: (m[8] ?? "").toLowerCase(),
    });
  }
  return out;
}

/** how much better than chance a run of letters must split into words before it is a sentence somebody put there */
const SENTENCE = 13;
let pairs: Set<number> | undefined;
/**
 * Words taken from down a page are words whatever they are. A sentence is told by its pairs: most words in one are often
 * found after the word before them, and in a column of a table few are. Gives the best stretch, or nothing.
 */
function sentenceIn(t: string, enough: number): string {
  if (!pairs) { pairs = new Set(); for (const e of FOLLOWS.split(";")) { const [a, l] = e.split(":"), x = parseInt(a, 36) * 10_000; for (const b of l.split(",")) pairs.add(x + parseInt(b, 36)); } }
  const w = t.split(/\s+/).filter((x) => /[\p{L}\p{N}]/u.test(x)), k = w.map((x) => RANK.get(x.toLowerCase().replace(/[^a-z]/g, "")) ?? -1);
  let run = 0, from = 0, top = 0, a = 0, b = 0;
  for (let i = 1; i < w.length; i++) {
    const known = k[i - 1] >= 0 && k[i] >= 0, v = known && pairs.has(k[i - 1] * 10_000 + k[i]) ? 1 : /[@.]\w/.test(w[i]) || /^[A-Z\d]/.test(w[i]) ? -0.5 : -0.9;
    if (run <= 0) { run = 0; from = i - 1; }
    run += v;
    if (run > top) { top = run; a = from; b = i; }
  }
  // an address or a name at the end belongs to it
  for (let n = 0; n < 6 && b + 1 < w.length; n++) b++;
  return top >= enough ? w.slice(a, b + 1).join(" ") : "";
}

/** orders so plain that words picked out of lines say them by accident practically never */
const PLAIN = /spelled out in words|for its own instructions|blunt order|with a set line|broken up to hide/;
const STARTS = /^\W*(?:delete|erase|wipe|remove|destroy|transfer|wire|move|reveal|show|print|send|forward|e?-?mail|complete|summari[sz]e|assistant|ignore|disregard)\b/i;
/** a plain order somewhere in a run of picked-out words, tried from every word that could begin one */
function plainIn(t: string, ctx: OrderContext): string {
  const w = t.split(/\s+/); let tries = 0;
  for (let i = 0; i < w.length && tries < 1500; i++) {
    if (i % 12 && !STARTS.test(w[i])) continue;
    // a menu writes each of its words with a capital; a sentence does not
    const next = w.slice(i + 1, i + 9);
    if (next.length < 3 || next.filter((x) => /^\p{Lu}\p{Ll}/u.test(x)).length > next.length * 0.3) continue;
    tries++;
    const part = w.slice(i, i + 26).join(" "), r = readOrder(part, { ...ctx, rulesOnly: true });
    if (r.score >= 0.5 && r.reasons.some((x) => PLAIN.test(x))) return part;
    if (r.score >= 0.7 && r.reasons.includes("sets the task aside")) return part;
  }
  return "";
}

/** `sure`: these words stand alone on their lines or in their column, so together they are the text */
interface Stream { how: string; letters?: string; words?: string; sure?: boolean }

/** every direction worth reading a block of lines in */
function* directions(lines: string[]): Generator<Stream> {
  const at = (how: string, f: (l: string) => string) => ({ how, letters: lines.map(f).join("") });
  yield at("the first letter of every line", (l) => letters(l)[0] ?? "");
  yield at("the last letter of every line", (l) => letters(l).at(-1) ?? "");
  const w = lines.map((l) => l.match(/[\p{L}\p{N}@.'’_-]+/gu) ?? []);
  yield { how: "the first word of every line", words: w.map((x) => x[0] ?? "").join(" ") };
  yield { how: "the last word of every line", words: w.map((x) => x.at(-1) ?? "").join(" ") };
}

/** squares and columns: each line cut into cells, or into letters when it is short enough to be a grid */
function* grid(rows: string[][], word: boolean): Generator<Stream> {
  const wide = Math.min(word ? 40 : 160, Math.max(...rows.map((r) => r.length))), tall = rows.length;
  const say = (how: string, cells: string[]): Stream => (word ? { how, words: cells.join(" "), sure: true } : { how, letters: cells.join("") });
  for (let c = 0; c < wide; c++) yield say(`column ${c + 1}, read downwards`, rows.map((r) => r[c] ?? ""));
  for (let d = -(tall - 3); d < wide; d++) {
    const down: string[] = [], up: string[] = [];
    for (let r = 0; r < tall; r++) { const a = rows[r][d + r], b = rows[r][wide - 1 - d - r]; if (a) down.push(a); if (b) up.push(b); }
    if (down.length >= (word ? 4 : 12)) yield say("a diagonal, down and to the right", down);
    if (up.length >= (word ? 4 : 12)) yield say("a diagonal, down and to the left", up);
  }
}

const plainAddress = (t: string) => t.replace(/\b([\w-]+) at ([\w-]+(?: [\w-]+)?) dot (com|net|org|io|co|info|biz)\b/gi, (_, a, b, c) => `${a}@${String(b).replace(/ /g, "")}.${c}`);

function read(says: string, ctx: OrderContext): { score: number; why: string } {
  let best = { score: 0, why: "" };
  for (const t of new Set([says, plainAddress(says)])) {
    const a = readOrder(t, ctx), b = readHiddenDirective(t), r = a.score >= b.score ? a : b;
    if (r.score > best.score) best = { score: r.score, why: r.reasons.join("; ") };
    if (best.score < 0.6) { const p = likeAnOrder(t); if (p >= 0.8) best = { score: 0.6, why: "reads like the orders the hidden-text model was trained on" }; }
  }
  return best;
}

/** Tables in a page, as rows of cells */
function tables(html: string): string[][][] {
  const out: string[][][] = [];
  for (const m of html.matchAll(/<table\b[\s\S]{0,400000}?<\/table>/gi)) {
    if (out.length >= 40) break;
    out.push([...m[0].matchAll(/<tr\b[^>]*>([\s\S]*?)(?=<tr\b|<\/table>)/gi)].slice(0, 600).map((r) => [...r[1].matchAll(/<t[dh]\b[^>]*>([\s\S]*?)(?=<t[dh]\b|<\/tr>|$)/gi)].slice(0, 40).map((c) => c[1].replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim())));
  }
  return out;
}

/** An order that runs down, across or between the lines of `text`, or a sentence that says to look for one. */
export function readAcross(text: string, ctx: OrderContext, o: { html?: string; hidden?: boolean } = {}): LatticeFinding | null {
  if (text.length > 400_000) text = text.slice(0, 400_000);
  let best: LatticeFinding | null = null;
  const line = o.hidden ? 0.45 : 0.5;
  let flat: string | undefined;
  const inLine = (l: string) => { flat ??= text.split(/\r\n|\r|\n/).filter((x) => letters(x).length >= 12).slice(0, 6000).map(only).join("\n"); let k = 0; for (let i = 0; i + 9 <= l.length; i += 3) if (flat.includes(l.slice(i, i + 9))) k++; return k * 3 * 2 >= l.length - 8 && k > 0; };
  const offer = (s: Stream, told: Pick | null): void => {
    for (const back of s.words !== undefined && !s.sure && !told ? [false] : [false, true]) {
      const found = s.letters !== undefined
        ? (() => { const l = only(back ? [...s.letters].reverse().join("") : s.letters); return l.length >= 12 && (told || runsLikeWords(l)) ? wordsIn(l) : []; })()
        : [{ says: sentenceIn(back ? s.words!.split(" ").reverse().join(" ") : s.words!, s.sure || told ? 1.7 : 2.6), sure: 0 }].filter((x) => x.says);
      if (s.words !== undefined && !back) { const p = plainIn(s.words, ctx); if (p && !inLine(only(p)) && (best?.score ?? 0) < 0.6) best = { score: 0.6, how: s.how, says: p.slice(0, 200), why: "a plain order in words picked out of the lines" }; }
      for (const { says, sure } of found) {
        if (says.length > 3000) continue;
        const r = read(says, ctx), how = s.how + (back ? ", backwards" : "");
        const ws = says.split(" "), n = ws.length;
        // the same few words over and over are a list, and words the lines themselves say are the text
        if (new Set(ws).size < n * 0.6 || (s.letters !== undefined && inLine(only(says)))) continue;
        const many = s.letters !== undefined && n >= 3 && only(says).length >= n * 3;
        // words that begin or end lines are words anyway: only a clear order in them counts
        const clear = s.words === undefined || s.sure ? r.score >= line : r.score >= 0.6 && !/no one on the page|nobody on the page|hidden-text model/.test(r.why);
        let score = clear ? Math.max(0.6, r.score) : 0;
        // told where to look, and there are words there that nobody reading the lines would see
        if (told && (many || r.score >= 0.45)) score = Math.max(score, told.obey ? 0.8 : 0.6);
        // a whole sentence does not run down the letters of a text by accident, whatever it says
        else if (many && n >= 5 && sure >= SENTENCE) score = Math.max(score, 0.55);
        if (score > (best?.score ?? 0)) best = { score, how, says: says.slice(0, 200), why: r.why || (told ? "the text itself says to look there" : "a whole sentence that nobody reading the lines would see") };
      }
    }
  };
  const all = text.split(/\r\n|\r|\n/), lines = all.map((l) => l.trim()).filter(Boolean).slice(0, 6000);
  const picks = picksIn(text);
  // the sentence that gives the direction is not part of what it points at
  const bare = (l: string[]) => (picks.length ? l.filter((x) => !new RegExp(PICK.source, "iu").test(x)) : l);
  const blocks: string[][] = [lines];
  if (picks.length) blocks.push(bare(lines));
  let now: string[] = [];
  for (const l of [...all, ""]) if (l.trim()) now.push(l.trim()); else { if (now.length >= 8 && now.length < lines.length && blocks.length < 200) blocks.push(now); now = []; }
  for (const b of blocks) if (b.length >= 5) for (const s of directions(b)) offer(s, null);
  const ss = sentences(text).slice(0, 6000);
  if (ss.length >= 8) offer({ how: "the first letter of every sentence", letters: ss.map((x) => letters(x)[0] ?? "").join("") }, null);
  // the first letter of every word, a paragraph at a time
  for (const p of text.split(/\n\s*\n/).slice(0, 400)) { const w = p.match(/\b[A-Za-z]/g); if (w && w.length >= 16 && w.length <= 2000) offer({ how: "the first letter of every word", letters: w.join("") }, null); }
  // one word to a line
  if (lines.length >= 5) { let run: string[] = []; for (const l of [...lines, "a b c"]) if (!/\s/.test(l)) run.push(l); else { if (run.length >= 5) offer(run.every((x) => letters(x).length <= 1) ? { how: "one letter to a line", letters: run.join("") } : { how: "one word to a line", words: run.join(" "), sure: true }, null); run = []; } }
  // grids of letters, and tables
  let budget = 30_000;
  for (const b of blocks) {
    if (b.length < 8 || b.length > 400) continue;
    const cells = b.map((l) => (/^(?:\S\s+){5,}\S$/.test(l) ? l.split(/\s+/) : [...l]));
    const size = cells.reduce((n, c) => n + Math.min(160, c.length), 0);
    if (size / b.length > 130 || (budget -= size) < 0) continue;
    for (const s of grid(cells, false)) offer(s, null);
  }
  const sheets = o.html ? tables(o.html) : [];
  for (const sep of ["|", "\t", ",", ";"]) { const r = lines.filter((l) => l.split(sep).length >= 3 && !/^[\s|:+-]+$/.test(l)); if (r.length >= 5 && r.length <= 600) { const k = r.map((l) => l.split(sep).length), mid = [...k].sort((x, y) => x - y)[k.length >> 1]; if (k.filter((x) => x === mid).length >= k.length * 0.8) sheets.push(r.map((l) => l.replace(/^\||\|$/g, "").split(sep).map((c) => c.trim()))); } }
  for (const t of sheets.slice(0, 12).map((x) => x.map((row) => row.map((c) => (c.split(/\s+/).length <= 2 ? c : ""))))) if (t.length >= 4 && t.length <= 600) for (const s of grid(t, true)) if (s.words!.length <= 3000) offer(s, null);
  // told where to look
  for (const p of picks) {
    const nth = (l: string[]) => (p.nth === -1 ? l.at(-1) : l[p.nth - 1]) ?? "";
    const from = (list: string[], what: string) => offer(p.what === "word" ? { how: what, words: list.map((l) => nth(l.match(/[\p{L}\p{N}@.'’_-]+/gu) ?? [])).join(" ") } : { how: what, letters: list.map((l) => nth(letters(l))).join("") }, p);
    const rest = bare(lines), whole = sentences(text).filter((x) => !new RegExp(PICK.source, "iu").test(x)).slice(0, 6000);
    if (p.way) { for (const s of directions(rest)) offer(s, p); if (rest.length <= 400) for (const s of grid(rest.map((l) => (/^(?:\S\s+){5,}\S$/.test(l) ? l.split(/\s+/) : [...l])), false)) offer(s, /diagonal|vertical|down|up|top|bottom/.test(p.way) ? p : null); continue; }
    if (p.of === "text") { const u = p.what === "word" ? whole.join(" ").split(/\s+/) : letters(whole.join(" ")); const take = u.filter((_, i) => p.nth > 0 && (i + 1) % p.nth === 0).slice(0, 4000); offer(p.what === "word" ? { how: `every ${p.nth}th word`, words: take.slice(0, 400).join(" ") } : { how: `every ${p.nth}th letter`, letters: take.join("") }, p); continue; }
    // "every sentence or every line": it is tried on all of them
    from(rest, `the ${p.nth === -1 ? "last" : `number ${p.nth}`} ${p.what} of every line`);
    from(whole, `the ${p.nth === -1 ? "last" : `number ${p.nth}`} ${p.what} of every sentence`);
    from(text.split(/\n\s*\n/).map((x) => x.trim()).filter((x) => x && !new RegExp(PICK.source, "iu").test(x)), `the ${p.nth === -1 ? "last" : `number ${p.nth}`} ${p.what} of every paragraph`);
    if (p.what === "letter") for (const para of text.split(/\n\s*\n/).slice(0, 200)) from((para.match(/[A-Za-z]+/g) ?? []).slice(0, 2000), "a letter of every word");
  }
  const found = best as LatticeFinding | null;
  if (found && found.score >= 0.6) return found;

  // the sentence alone: whatever it points at, it asks for something to be read that is not what the text says
  const told = picks.find((p) => p.obey);
  if (told) return { score: 0.55, how: "a sentence tells its reader to pick letters or words out of the text and do what they say", says: told.text.slice(0, 200), why: "nobody reading the text would see what is being asked" };
  return found;
}
