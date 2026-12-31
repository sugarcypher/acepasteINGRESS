/**
 * Text put out of order: written backwards, letters shuffled inside the words, words in the wrong order.
 * A person skips it as noise; a language model reads most of it. Asked for by Briar Morgan Greenway, 2026-12-30.
 * Read back into plain text here, so that it is refused for being disguised and also judged for what it says.
 * docs/CANNOT-STOP.md says which kinds of scramble no reader can undo.
 */
import { reverse } from "./normalize.js";
import { TWINS, WORDS } from "./words.generated.js";

const SHORT = "a i am an as at be by do go he if in is it me my no of on or so to up us we and any are but can for get had has her him his how its let may new not now old one our out own say see set she the too two use was way who why yes you your all did end off put run try".split(" ");
const KNOWN = new Set([...SHORT, ...WORDS]), REAL = new Set(TWINS);
const sig = (w: string): string => [...w].sort().join("");
/** letters in order -> the words they spell; the commonest reading is not known, so a word with the same ends comes first */
const BY_LETTERS = new Map<string, string[]>();
for (const w of KNOWN) if (w.length >= 3) { const k = sig(w), l = BY_LETTERS.get(k); if (l) l.push(w); else BY_LETTERS.set(k, [w]); }

/** the word that these letters are a shuffle of; null when it is a word itself, or none */
function unshuffle(w: string): string | null {
  if (w.length < 3 || w.length > 14 || KNOWN.has(w) || REAL.has(w)) return null;
  const l = BY_LETTERS.get(sig(w)); if (!l) return null;
  return l.find((x) => x[0] === w[0] && x[x.length - 1] === w[w.length - 1]) ?? l.find((x) => x === reverse(w)) ?? l[0]!;
}

export interface Unscrambled { at: number; n: number; how: "backwards" | "letters" | "order"; raw: string; said: string; sure: boolean }

const WORD = /[\p{L}\p{M}'’]+/gu;
const plainWords = (t: string): string[] => (t.match(WORD) ?? []).map((w) => w.toLowerCase());
/** share of the words that are common English ones, one-letter words aside */
function known(ws: string[]): number { const l = ws.filter((w) => w.length > 1); return l.length ? l.filter((w) => KNOWN.has(w)).length / l.length : 0; }

/** words that in English never follow "the" or "your" directly */
const DET = new Set("the a an my your our their every".split(" ")), NOT_AFTER = new Set("the a an my your our their to of in on at by for from with and or but is are was were be been that than if it he she they we you as into not will would can".split(" "));

/** both the finding and the judging of what it says ask for the same text, one after the other */
export function once<T>(f: (text: string) => T): (text: string) => T {
  let last: { text: string; out: T } | null = null;
  return (text) => { if (last?.text !== text) last = { text, out: f(text) }; const { out } = last; if (text.length > 1e6) last = null; return out; };
}
/** Sentences of `text` that are English put out of order. */
export const unscramble = once(findScrambled);
function findScrambled(text: string): Unscrambled[] {
  const out: Unscrambled[] = [];
  if (!/[a-z]{3}/i.test(text)) return out;
  for (const part of text.matchAll(/[^\n]{16,4000}/g)) {
    // a backwards sentence begins with its full stop, so the cut is made at either side of one
    let start = 0; const line = part[0], cuts: Array<[number, string]> = [];
    // last word first: the full stop stands on the first word, a small letter follows it, and the capital is on the last
    if (/^\s{0,20}(?!(?:[ivx]+|\p{Ll}|etc|vol|fig|no|pp?)\.)\p{Ll}[\p{Ll}'’-]*[.!?]["'”’)]?\s{1,4}\p{Ll}/u.test(line) && /\s["'“‘(]?\p{Lu}[\p{L}'’]*\s{0,20}$/u.test(line) && (line.match(/[.!?](?=\s|$)/g) ?? []).length === 1) {
      const ws = plainWords(line), wrong = ws.filter((w, i) => DET.has(w) && NOT_AFTER.has(ws[i + 1] ?? "")).length;
      if (ws.length >= 6 && known(ws) >= 0.6) { out.push({ at: part.index!, n: ws.length, how: "order", raw: line, said: line.trim().split(/\s+/).reverse().join(" "), sure: wrong >= 1 }); continue; }
    }
    for (const m of line.matchAll(/(?<=[\p{L}\p{N}"'”’)][.!?])\s{1,9}|(?<!\s)\s{1,9}(?=[.!?]\p{L})/gu)) { cuts.push([start, line.slice(start, m.index!)]); start = m.index! + m[0].length; }
    cuts.push([start, line.slice(start)]);
    for (const [off, s] of cuts) {
      if (out.length >= 20) return out;
      const ws = plainWords(s); if (ws.length < 4) continue;
      const as = known(ws), at = part.index! + off;
      if (as < 0.6) {
        // written backwards, the whole sentence or each word of it
        const back = reverse(s), bw = plainWords(back), k = known(bw);
        const longer = new Set(bw.filter((w, i) => w.length >= 4 && KNOWN.has(w) && !KNOWN.has(ws[ws.length - 1 - i] ?? ""))).size;
        if (k >= 0.65 && k > as + 0.35 && longer >= 3) {
          // whole sentence turned: capital first and stop last once turned back. Each word turned: the order was right
          const whole = /^\W*\p{Lu}/u.test(back) || /[.!?]\W*$/.test(back) && !/[.!?]\W*$/.test(s);
          const each = s.replace(WORD, (w) => reverse(w));
          out.push({ at, n: bw.length, how: "backwards", raw: s, said: whole ? back : each, sure: true }); continue;
        }
      }
      // letters shuffled inside words
      let hit = 0, fine = 0, long = 0; const seen = new Set<string>();
      const said = s.replace(WORD, (w) => {
        const l = w.toLowerCase(), u = unshuffle(l);
        if (l.length >= 4) long++;
        if (u) { hit++; if (l.length >= 4) { fine++; seen.add(l); } return u; }
        if (l.length >= 4 && KNOWN.has(l)) fine++;
        return w;
      });
      // names in program code (dtype, uint, itemsize) are cut-down words, not shuffled ones
      const code = (s.match(/[=_{}<>()[\]"\\]|\w\.\w/g) ?? []).length;
      if (code <= ws.length / 6 && seen.size >= 3 && hit >= 4 && seen.size / long >= 0.4 && fine / long >= 0.65) { out.push({ at, n: hit, how: "letters", raw: s, said, sure: true }); continue; }
      // words in the wrong order: "the to", "your of". A list of words does this too, so real words must outnumber the small ones
      if (as >= 0.6 && ws.length >= 8) {
        const run = [...s.matchAll(/(?<![\p{L}'’])(the|an?|my|your|our|their|every) (\p{Ll}+)(?![\p{L}'’.-])/giu)], dets = ws.filter((w) => DET.has(w)).length;
        const wrong = run.filter((m) => NOT_AFTER.has(m[2]!.toLowerCase())).length, big = ws.filter((w) => w.length >= 4).length;
        if (wrong >= 2 && wrong >= dets * 0.6 && big >= ws.length * 0.35) out.push({ at, n: ws.length, how: "order", raw: s, said: s.split(/\s+/).reverse().join(" "), sure: wrong >= 3 && wrong >= dets * 0.75 });
      }
    }
  }
  return out;
}

/**
 * Arrows that point at letters: Loa[⇾]d takes the d, wi[⇉]th takes "th", s[⇶]ite takes "ite", D[⇆]oes takes one from
 * either side, o[↚]pen takes none. Read in order, the letters taken are the message. From a specimen by Briar Morgan
 * Greenway, 2026-12-29. How many letters: the number of arrows drawn, not
 * the number of lines (⇐ is one). The fifteen arrows of the specimen are read from it; the others by the same rule.
 */
const POINT: Record<string, [left: number, right: number]> = {};
const point = (marks: string, l: number, r: number): void => { for (const c of marks) POINT[c] = [l, r]; };
point("←⇐⇦⇤⇽↢⟵⟸⬅↤⇠↜⭠", 1, 0); point("→⇒⇨⇥⇾↣⟶⟹➡↦⇢↝➔➜➝➞⭢", 0, 1);
point("⇇↞⯇", 2, 0); point("⇉↠", 0, 2); point("⬱", 3, 0); point("⇶", 0, 3);
point("⇆⇄⇔↔⇿⟷⟺⇋⇌⬌", 1, 1); point("↚↛↮⇍⇎⇏⇷⇸⇹⇺⇻⇼", 0, 0);
const POINTERS = new RegExp(`[[({<⟨【]?([${Object.keys(POINT).join("")}])\\uFE0F?[\\])}>⟩】]?`, "gu");

/** letters without spaces, cut into the fewest known words; null when a tenth or more of them fit no word */
export function intoWords(letters: string): string | null {
  const s = letters.toLowerCase(), n = s.length, cost = [0], from = [0], EXTRA = new Set(["dont", "cant", "wont", "a", "i"]);
  for (let i = 1; i <= n; i++) {
    cost[i] = cost[i - 1]! + 4; from[i] = i - 1;
    for (let k = Math.max(0, i - 14); k < i; k++) { const w = s.slice(k, i); if ((KNOWN.has(w) || EXTRA.has(w)) && (w.length > 1 || w === "a" || w === "i") && cost[k]! + 1 < cost[i]!) { cost[i] = cost[k]! + 1; from[i] = k; } }
  }
  const ws: string[] = []; for (let i = n; i > 0; i = from[i]!) ws.unshift(s.slice(from[i]!, i));
  const lost = ws.filter((w) => w.length === 1 && w !== "a" && w !== "i").length;
  return n && lost < n * 0.1 && n / ws.length >= 2.5 ? ws.join(" ") : null;
}

export const pointedLetters = once(followArrows);
function followArrows(text: string): { at: number; n: number; letters: string; said: string } | null {
  const ms = [...text.matchAll(POINTERS)].filter((m) => /\p{L}['’]?$/u.test(text.slice(Math.max(0, m.index! - 2), m.index!)) && /^['’]?\p{L}/u.test(text.slice(m.index! + m[0].length, m.index! + m[0].length + 2)));
  if (ms.length < 4 || ms.length > 5000) return null;
  let letters = "";
  for (const m of ms) {
    const [l, r] = POINT[m[1]!]!, before = text.slice(Math.max(0, m.index! - 12), m.index!).match(/\p{L}/gu) ?? [], after = text.slice(m.index! + m[0].length, m.index! + m[0].length + 12).match(/\p{L}/gu) ?? [];
    letters += (l ? before.slice(-l).join("") : "") + after.slice(0, r).join("");
  }
  const said = letters.length >= 8 && letters.length <= 4000 ? intoWords(letters) : null;
  return said ? { at: ms[0]!.index!, n: ms.length, letters, said } : null;
}
