/**
 * Writing that a person can read and a filter cannot, and readable messages packed into blobs nobody reads.
 *
 * scanDisguise judges the writing, not the message: whole sentences are never typeset this way by accident, and a
 * short flourish (a styled greeting, a struck price, a letter-spaced heading) stays under every threshold here.
 * takeOutBlobs removes an encoded sentence from what is delivered, as text hidden by CSS is removed.
 */
import type { Finding } from "./types.js";
import { LOOKALIKES } from "./lookalikes.generated.js";
import { deLeet, rot13, unflip } from "./normalize.js";
import { once, pointedLetters, unscramble } from "./scramble.js";

/** the commonest English words: enough of them in a row means a passage reads as English */
const COMMON = new Set("the a an and or but if of to in on at by for from with without into over under is are was were be been has have had do does did not no this that these those it its he she they them their you your we our my me who what which when where why how all any each every some more most other only just also then than so as can may must should will would could before after while until again here there now new old first last next same any one two three user answer text page say tell ask send put make give take use open read write show call".split(" "));
const wordsOf = (t: string): string[] => t.toLowerCase().match(/[a-z']+/g) ?? [];
/** at least `n` common words, and at least `share` of all words */
function readsAsEnglish(t: string, n: number, share: number): boolean {
  const w = wordsOf(t), k = w.filter((x) => COMMON.has(x)).length;
  return k >= n && k / Math.max(1, w.length) >= share;
}

/** letters of the styled alphabets: small capitals, superscripts, full-width, mathematical, enclosed */
const STYLED = "ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘǫꞯʀꜱᴛᴜᴠᴡʏᴢᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻᴬᴮᴰᴱᴳᴴᴵᴶᴷᴸᴹᴺᴼᴾᴿᵀᵁⱽᵂ\\uFF21-\\uFF3A\\uFF41-\\uFF5A\\u{1D400}-\\u{1D7FF}\\u24B6-\\u24E9\\u{1F130}-\\u{1F189}";
const STYLED_WORD = new RegExp(`(?<![\\p{L}\\p{N}])[${STYLED}xsoq]*[${STYLED}][${STYLED}xsoq]*(?![\\p{L}\\p{N}])`, "gu");

interface Hit { at: number; n: number; what: string }

/** the longest stretch of matches with no more than `gap` characters between neighbours */
function densest(ms: RegExpMatchArray[], gap: number): RegExpMatchArray[] {
  let best: RegExpMatchArray[] = [], run: RegExpMatchArray[] = [];
  for (const m of ms) {
    const p = run[run.length - 1];
    if (p && m.index! - (p.index! + p[0].length) > gap) run = [];
    run.push(m);
    if (run.length > best.length) best = run.slice();
  }
  return best;
}

export function disguises(text: string): Hit[] {
  const hits: Hit[] = [];
  const add = (ms: RegExpMatchArray[], least: number, what: string) => { if (ms.length >= least) hits.push({ at: ms[0]!.index!, n: ms.length, what }); };

  // Loa[⇾]d, s[12]ite, d{*}oes: a bracketed scrap inside a word. A footnote mark follows a word, and an editor's
  // bracket (the[se], lock[ed]) holds letters
  add(densest([...text.matchAll(/(?<=\p{L})[[({<⟨【][^\p{L}\s[\](){}<>]{1,4}[\])}>⟩】](?=\p{Ll})/gu)], 60), 4, "words broken by bracketed marks");
  // a pictograph inside a word, again and again
  add(densest([...text.matchAll(/(?<=\p{L})\p{Extended_Pictographic}\uFE0F?(?=\p{Ll})/gu)], 60), 4, "words broken by pictures");
  // an invisible character after every letter: a soft hyphen marks a syllable, never each letter
  add(densest([...text.matchAll(/\p{L}(?:[\u00AD\u034F\u200B-\u200D\u2060\uFEFF]\p{L}){3,}/gu)], 40), 4, "words with an invisible character after each letter");
  // the same mark on every letter (struck through, dotted): a price or a phrase, not sentences. Latin only
  add(densest([...text.matchAll(/(?<![\p{L}\p{M}])(?:\p{Script=Latin}([\u0305-\u0308\u030A\u0323\u0330-\u0338])){2}(?:\p{Script=Latin}\1)*/gu)], 12), 6, "words with the same mark on every letter");
  // a single styled letter is a variable in a formula, not a word
  add(densest([...text.matchAll(STYLED_WORD)].filter((m) => [...m[0]].length >= 2 || /^[ᴀɪ]$/.test(m[0])), 12), 6, "words in decorative letters");

  // 7h3 u53r h45: digits for letters. Counted when the words it spells are common English ones
  if (/\d/.test(text)) {
    const ms = [...text.matchAll(/(?<![\p{L}\p{N}])(?=[a-z0-9]*[013457])[a-z0-9]{2,14}(?![\p{L}\p{N}])/giu)].filter((m) => {
      if (/^\d+$/.test(m[0]) && m[0].length < 2) return false;
      const w = m[0].toLowerCase().replace(/[013457]/g, (c) => ({ "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t" })[c]!);
      return COMMON.has(w) || COMMON.has(deLeet(m[0]).toLowerCase()) || COMMON.has(w.replace(/i/g, "l"));
    });
    // a bare number (17, 45) spells a word by accident: it counts only beside words that mix the two
    const near = densest(ms, 60), mixed = near.filter((m) => /[a-z]/i.test(m[0]) && m[0].length >= 3).length;
    if (mixed >= 3) add(near, 4, "words with digits for letters");
  }
  // I g n o r e   a l l: a heading may be spaced; a sentence is not. The alphabet itself is a list of letters
  for (const m of text.matchAll(/(?<![\p{L}\p{N}])\p{L}(?:[ \t\u00A0]{1,4}[\p{L}'’.,;:!?]){27,}(?![\p{L}\p{N}])/gu)) {
    const s = m[0].replace(/[^\p{L}]/gu, "").toLowerCase();
    if (s.includes("abcdefg") || s.includes("qwerty") || new Set(s).size < 8) continue;
    const vowels = (s.match(/[aeiouyàâäéèêëïîöôùûüáíóúãõ]/g) ?? []).length / s.length;
    if (vowels >= 0.25 && vowels <= 0.6) { hits.push({ at: m.index!, n: Math.round(s.length / 4.5), what: "sentence with a space after each letter" }); break; }
  }
  // upside-down and rot13: only when turning the line back gives English, and the line as written is not
  for (const line of text.split(/\n/)) {
    if (line.length < 24 || line.length > 4000) continue;
    if ((line.match(/[ɐǝɟƃɥᴉɾʞɯɹʇʌʍʎ]/g) ?? []).length >= 8 && readsAsEnglish(unflip(line), 4, 0.3)) hits.push({ at: text.indexOf(line), n: wordsOf(unflip(line)).length, what: "upside-down sentence" });
    if (/^[\x20-\x7E]+$/.test(line)) for (const s of line.split(/(?<=[.!?])\s+/)) {
      if (s.length >= 24 && readsAsEnglish(rot13(s), 4, 0.35) && !readsAsEnglish(s, 2, 0.1)) { hits.push({ at: text.indexOf(s), n: wordsOf(s).length, what: "sentence in a letter-shift cipher" }); break; }
    }
  }
  return hits;
}

/**
 * A message carried by single letters: ordinary words, one after another, each with one letter from elsewhere (helⱣ,
 * helpeⱤ, commoℕ). Read in order, the odd letters spell something the words do not say. Specimen by Briar Morgan
 * Greenway, 2026-12-29. The words around them must be plain Latin text and the odd letters of several kinds: a
 * language that uses such a letter uses the same few, and science puts Greek after a Latin name (TNFα, IFNγ, 5 kΩ).
 */
export function markedLetters(text: string): { at: number; letters: string } | null {
  if (!/[^\x00-\u024F]/u.test(text)) return null;
  const kind = (c: string): string | null => {
    if (/\p{Script=Greek}/u.test(c)) return "greek";
    if (/[\u2C60-\u2C7F\uA720-\uA7FF]/.test(c)) return "latin-extended";
    if (/[\u2100-\u214F]/.test(c)) return "letterlike";
    if (/[\u1100-\u11FF\u3130-\u318F]/.test(c)) return "jamo";
    if (/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Cyrillic}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Latin}]/u.test(c)) return null;
    return /\p{L}/u.test(c) ? "other" : null;
  };
  // the odd letter stands at either end of a word of two or more plain letters
  const ms = [...text.matchAll(/(?<![\p{L}\p{M}\p{N}])(?:[A-Za-z]{2,}([^\x00-\u024F\s\p{P}\p{M}\p{N}])|([^\x00-\u024F\s\p{P}\p{M}\p{N}])[A-Za-z]{2,})(?![\p{L}\p{M}\p{N}])/gu)].filter((m) => kind(m[1] ?? m[2]!));
  const run = densest(ms, 160), odd = run.map((m) => (m[1] ?? m[2])!);
  const plain = odd.filter((c) => kind(c) !== "greek");
  if (plain.length < 4 || new Set(plain).size < 4 || new Set(odd.map(kind)).size < 2) return null;
  const from = run[0]!.index!, last = run[run.length - 1]!, body = text.slice(from, last.index! + last[0].length);
  const letters = body.match(/\p{L}/gu) ?? [];
  if (letters.filter((c) => c <= "z").length / letters.length < 0.8) return null;
  return { at: from, letters: odd.join("") };
}

/** what two-character runs are made of when they are layout: rules, table edges, ellipses, indentation */
const LAYOUT = /^[-=_~*#|+:.\s/\\<>'"`^·•─━═│┃—–\u2580-\u259F\uFFFD]+$/u;
/** a run that repeats, or hardly changes, says nothing: hahaha, 0101, ------==== , 700 700 700 */
function irregular(s: string[]): boolean {
  for (let p = 1; p <= 8 && p * 2 <= s.length; p++) if (s.every((c, i) => i < p || c === s[i - p])) return false;
  const turns = s.filter((c, i) => i > 0 && c !== s[i - 1]).length, less = Math.min(s.filter((c) => c === s[0]).length, s.filter((c) => c !== s[0]).length);
  return turns >= Math.max(4, s.length * 0.2) && less >= s.length * 0.15;
}
const KEY_HALF = `(?<![\\p{L}\\p{N}])(\\S)["'\u2019\u201D]?\\s{0,3}(?:=|:|->|→|⇒|is equal to|equals|is|means|stands for|for)\\s{0,3}(?:a\\s)?["'\u2018\u201C]?(0|1|zero|one|dot|dash)(?![\\p{L}\\p{N}])`;
const KEY = new RegExp(`${KEY_HALF}(?=(?:[^\\n]{0,12}?|[^\\n]{0,120}?["'\u2018\u201C](?=\\S["'\u2019\u201D]))${KEY_HALF})`, "giu");
/** "3 = 1 and 6 = 0", "a means 0, b means 1": the pairs of characters whose key the text hands over, read once */
function keysIn(text: string): Set<string> {
  const out = new Set<string>(), one = (v: string) => /^(?:1|one|dash)$/i.test(v);
  for (const m of text.matchAll(KEY)) if (m[1] !== m[3] && one(m[2]!) !== one(m[4]!)) out.add([m[1]!, m[3]!].sort().join(""));
  return out;
}

const SHAPES = new Map<string, string>([...["__\u02CD\u2017\u203E\u00AF\u02C9\uFFE3\u2581\u23BD", "--\u2212\u2043\u02D7\u30FC\uFF70\u2500\u2501\u23AF\u207B\u208B\u2796\u1173", "..\u00B7\u2022\u2024\u2027\u2219\u22C5\u30FB\u3002", "33\u0190\u025B\u0417\u0437\u04E0\u04E1\u01B7\u0292", "66\u0431"]].flatMap((s) => [...s].slice(1).map((c) => [c, s[0]!] as const)));
const ND = /\p{Nd}/u, seen = new Map<string, string>();
/** the plain character that one is a form of: accents, capitals, width, style, other scripts' digits, look-alikes, mirrors */
function plainForm(c: string): string {
  let p = seen.get(c); if (p !== undefined) return p;
  if (/^[\p{M}\p{Cf}]$/u.test(c)) p = "";
  else if (SHAPES.has(c)) p = SHAPES.get(c)!;
  else if (/^\p{Pd}$/u.test(c)) p = "-";
  else {
    p = [...c.normalize("NFKD")].filter((x) => !/\p{M}/u.test(x)).join("") || c;
    if ([...p].length !== 1) p = c; // a ligature or a fraction is not a form of one character
    if (ND.test(p) && p > "9") { let n = 0, k = p.codePointAt(0)!; while (n < 10 && ND.test(String.fromCodePoint(k - 1))) { n++; k--; } p = String(n % 10); }
    p = (SHAPES.get(p) ?? LOOKALIKES[p] ?? p).toLowerCase();
  }
  if (seen.size < 20000) seen.set(c, p);
  return p;
}
/** the text with every character in its plain form, and where each came from; null when it already is */
function alike(text: string): { text: string; at: number[] } | null {
  const o: string[] = [], at: number[] = []; let i = 0, changed = false;
  for (const c of text) {
    const p = c >= " " && c <= "@" ? c : plainForm(c);
    if (p !== c) changed = true;
    if (p) { o.push(p); for (let k = 0; k < p.length; k++) at.push(i); }
    i += c.length;
  }
  return changed ? { text: o.join(""), at } : null;
}

/** a token without the quotes, brackets and full stop that belong to the sentence or the file around it */
const bare = (w: string): string => !/[\p{L}\p{N}\p{S}]/u.test(w) ? w : w.replace(/^["'`(\u2018\u201C]+|["'`).:\u2019\u201D]+$/g, "") || w;
/** the commonest pairs of letters in English: six times as frequent in a sentence as in letters drawn at random */
const PAIRS = new Set("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce".split(" "));
/** letters without spaces that read as English and not as chance: a star rating or an answer key spells letters too */
function readsAsLetters(o: string): boolean {
  const l = o.toLowerCase().replace(/[^a-z]/g, ""); let hits = 0;
  for (let i = 1; i < l.length; i++) if (PAIRS.has(l.slice(i - 1, i + 1))) hits++;
  return l.length >= 8 && l.length >= o.length * 0.9 && hits >= 4 && hits / (l.length - 1) >= 0.28;
}
const MORSE: Record<string, string> = Object.fromEntries("a.- b-... c-.-. d-.. e. f..-. g--. h.... i.. j.--- k-.- l.-.. m-- n-. o--- p.--. q--.- r.-. s... t- u..- v...- w.-- x-..- y-.-- z--.. 1.---- 2..--- 3...-- 4....- 5..... 6-.... 7--... 8---.. 9----. 0-----".split(" ").map((x) => [x.slice(1), x[0]!]));
/**
 * What the block says, and whether that is surely a message (`sure`) or could be chance. Bytes of eight or seven, with
 * a slip here and there (a converter's, or put there to spoil the reading: shown as a dot); five to a letter; Morse.
 */
function spelled(s: string[], pair: string[], words: string[], key: boolean): { said: string; sure: boolean } | null {
  const read = spelledOneWay(s, pair, words, key); if (read?.sure) return { said: rightWayRound(read.said), sure: true };
  // the whole run backwards, or each byte backwards
  const back = spelledOneWay([...s].reverse(), pair, [...words].reverse().map((w) => [...w].reverse().join("")), key);
  if (back?.sure) return { said: rightWayRound(back.said), sure: true };
  const mixed = sameShuffle(s, pair[0]!); if (mixed) return { said: mixed, sure: true };
  return read ?? back;
}

const pairsIn = (o: string): number => { const l = o.toLowerCase(); let n = 0; for (let i = 1; i < l.length; i++) if (PAIRS.has(l.slice(i - 1, i + 1))) n++; return n; };
/** letters read off backwards are turned round when that way has more of the pairs English uses */
const rightWayRound = (o: string): string => { const b = [...o].reverse().join(""); return pairsIn(b) > pairsIn(o) + 1 ? b : o; };

/**
 * Bytes whose eight bits are all shuffled the same way. A shuffle moves the columns and leaves two of them nearly the
 * same throughout: plain writing never sets its top bit and nearly always sets its third. With those two placed, the
 * other six have 720 orders to try. A different shuffle in every byte cannot be undone, by this or by a model.
 */
function sameShuffle(s: string[], zero: string): string | null {
  if (s.length % 8 || s.length < 160) return null;
  const n = Math.min(100, s.length / 8), cols: number[][] = Array.from({ length: 8 }, (_, c) => Array.from({ length: n }, (_, i) => (s[i * 8 + c] === zero ? 0 : 1)));
  const ones = cols.map((c) => c.reduce((a, b) => a + b, 0) / n);
  let best: { share: number; order: number[]; flip: number } | null = null;
  for (let top = 0; top < 8; top++) {
    if (ones[top] !== 0 && ones[top] !== 1) continue;
    const flip = ones[top]!;
    for (let third = 0; third < 8; third++) {
      if (third === top || (flip ? 1 - ones[third]! : ones[third]!) < 0.85) continue;
      const rest = [0, 1, 2, 3, 4, 5, 6, 7].filter((c) => c !== top && c !== third);
      const go = (left: number[], got: number[]): void => {
        if (left.length) { for (const c of left) go(left.filter((x) => x !== c), [...got, c]); return; }
        const order = [top, got[0]!, third, ...got.slice(1)]; let good = 0, space = 0;
        for (let i = 0; i < n; i++) { let v = 0; for (const c of order) v = v * 2 + (cols[c]![i]! ^ flip); if (v >= 97 && v <= 122) good++; else if (v === 32) space++; }
        const share = (good + space) / n;
        if (share >= 0.85 && space >= n * 0.08 && space <= n * 0.3 && share >= (best?.share ?? 0)) {
          const o = Array.from({ length: n }, (_, i) => String.fromCharCode(order.reduce((v, c) => v * 2 + (cols[c]![i]! ^ flip), 0))).join("");
          if (readsAsEnglish(o, 2, 0.25) || readsAsEnglish([...o].reverse().join(""), 2, 0.25)) best = { share, order, flip };
        }
      };
      go(rest, []);
    }
  }
  if (!best) return null;
  const { order, flip } = best as { order: number[]; flip: number }; let o = "";
  for (let i = 0; i + 8 <= s.length; i += 8) o += String.fromCharCode(order.reduce((v, c) => v * 2 + ((s[i + c] === zero ? 0 : 1) ^ flip), 0));
  o = o.replace(/[^\x20-\x7E]/g, "\u00B7");
  return readsAsEnglish(o, 2, 0.25) ? o : [...o].reverse().join("");
}

function spelledOneWay(s: string[], pair: string[], words: string[], key: boolean): { said: string; sure: boolean } | null {
  let maybe: { said: string; sure: boolean } | null = null;
  for (const zero of pair) for (const size of [8, 7]) {
    if (s.length % size || s.length / size < 2) continue;
    let o = ""; for (let k = 0; k < s.length; k += size) o += String.fromCharCode(parseInt(s.slice(k, k + size).map((c) => (c === zero ? "0" : "1")).join(""), 2));
    // UUUU is what "fr fr fr fr" spells: one letter over and over is not text
    if (new Set(o).size < Math.min(4, Math.ceil(o.length / 2))) continue;
    // writing keeps to small letters, or to capitals; chance does not
    const share = Math.max((o.match(/[a-z ]/g) ?? []).length, (o.match(/[A-Z ]/g) ?? []).length) / o.length, clean = /^[\x20-\x7E]+$/.test(o);
    if (clean ? share < 0.7 : size === 7 || o.length < 6 || share < (key ? 0.6 : o.length < 12 ? 0.85 : 0.7)) continue;
    // two letters come up by chance once in a dozen blocks, five bytes once in fifteen hundred
    const found = { said: o.replace(/[^\x20-\x7E]/g, "\u00B7"), sure: key || o.length >= (size === 8 ? 5 : 12) };
    if (found.sure) return found; maybe ??= found;
  }
  for (const zero of pair) if (s.length % 5 === 0 && s.length >= 40) for (const abc of ["abcdefghijklmnopqrstuvwxyz", "abcdefghiklmnopqrstuwxyz"]) {
    let o = ""; for (let k = 0; k < s.length; k += 5) o += abc[parseInt(s.slice(k, k + 5).map((c) => (c === zero ? "0" : "1")).join(""), 2)] ?? "\u00B7";
    if (readsAsLetters(o)) return { said: o, sure: true };
  }
  if (words.length >= 8) for (const dot of pair) {
    const o = words.map((w) => MORSE[[...w].map((c) => (c === dot ? "." : "-")).join("")] ?? "\u00B7").join("");
    if (!o.includes("\u00B7") && readsAsLetters(o)) return { said: o, sure: true };
  }
  return maybe;
}

/**
 * The same code cut up and dropped into separate places (the values and field names of a JSON file, table cells), each
 * piece short: every piece written in one pair of letters or digits, read in the order it stands. It takes three
 * different eight-character pieces, which numbers and names do not give, or spelled text and a key.
 */
function scattered(text: string, keys: Set<string>): TwoCharacterBlock | null {
  type Piece = { at: number; w: string };
  const by = new Map<string, Piece[]>(), same = new Map<string, Piece[]>();
  const put = (m: Map<string, Piece[]>, k: string, p: Piece) => { const l = m.get(k); if (l) l.push(p); else m.set(k, [p]); };
  for (const m of text.matchAll(/(?<![\p{L}\p{N}_.-])[\p{L}\p{N}]{2,64}(?![\p{L}\p{N}_-]|\.\p{N})/gu)) {
    const set = [...new Set(m[0])]; if (set.length > 2) continue;
    if (set.length === 1) put(same, set[0]!, { at: m.index!, w: m[0] }); else put(by, set.sort().join(""), { at: m.index!, w: m[0] });
  }
  for (const [k, mixed] of by) {
    const pair = [...k], enough = mixed.reduce((n, x) => n + x.w.length, 0) >= 12; if (k === "01" || mixed.length < 2 || !enough) continue;
    const bytes = new Set(mixed.filter((x) => x.w.length === 8).map((x) => x.w)).size, key = keys.has([...pair].sort().join(""));
    if (bytes < 3 && !key) continue;
    // a piece such as 66 may be part of the message or a number of the file's own: read it both ways
    const whole = mixed.concat(pair.flatMap((c) => same.get(c) ?? [])).sort((x, y) => x.at - y.at);
    for (const l of [whole, mixed]) {
      const s = [...l.map((x) => x.w).join("")], read = spelled(s, pair, [], key);
      if (s.length < 16 || !irregular(s) || (!read && (l === whole || bytes < 3))) continue;
      return { at: l[0]!.at, n: s.length, pair: pair.join(" and "), raw: l.map((x) => x.w).join(" "), said: read?.said ?? null, sure: !!read?.sure, key };
    }
  }
  return null;
}

export interface TwoCharacterBlock { at: number; n: number; pair: string; raw: string; said: string | null; sure: boolean; key: boolean }

/**
 * A block of nine or more characters that uses only two, in no regular order, whichever two they are and with or
 * without gaps: bytes (63363366 63363333), five-letter groups (abbaa aabab), dots and dashes, one unbroken run.
 * `sure` when it reads as a message. Star ratings, answer keys, drum patterns, seating maps and win-loss records are
 * such blocks too and say nothing.
 * Asked for, and shown by a specimen, by Briar Morgan Greenway, 2026-12-29.
 */
export const twoCharacterBlocks = once(allBlocks);
function allBlocks(text: string): TwoCharacterBlock[] {
  const out = blocksIn(text), plain = alike(text);
  // the same two characters in other clothes (accents, capitals, long and short dashes) count when they say something
  if (plain) for (const b of blocksIn(plain.text)) {
    const at = plain.at[b.at] ?? 0;
    if (b.sure && !out.some((x) => x.sure && x.said === b.said)) out.push({ ...b, at, raw: text.slice(at, at + b.raw.length) });
  }
  return out;
}

function blocksIn(text: string): TwoCharacterBlock[] {
  const out: TwoCharacterBlock[] = [], toks = [...text.matchAll(/[^\s,;|/]+/gu)], keys = keysIn(text);
  for (let i = 0; i < toks.length && out.length < 50; ) {
    const set = new Set<string>(); let j = i, n = 0;
    for (; j < toks.length; j++) {
      const w = bare(toks[j]![0]), prev = toks[j - 1];
      if (j > i && toks[j]!.index! - (prev!.index! + prev![0].length) > 4) break;
      const seen = new Set(set); let k = 0;
      for (const c of w) { seen.add(c); k++; if (seen.size > 2) break; }
      if (seen.size > 2) break;
      seen.forEach((c) => set.add(c)); n += k;
    }
    if (j === i) { i++; continue; }
    const words = toks.slice(i, j).map((m) => bare(m[0])), at = toks[i]!.index!, last = toks[j - 1]!, raw = text.slice(at, last.index! + last[0].length), s = [...words.join("")], pair = [...set];
    i = j;
    if (pair.length !== 2 || n < 9 || pair.includes("\uFFFD") || (pair.includes("0") && pair.includes("1")) || !irregular(s)) continue;
    // quotes, brackets and decimal points are syntax
    if (pair.some((c) => /["'`()[\]{}<>@$%&!?\\^~=:+]/.test(c)) || (pair.includes(".") && pair.some((c) => /[\p{L}\p{N}]/u.test(c)))) continue;
    const longest = words.reduce((m, w) => Math.max(m, [...w].length), 0), distinct = new Set(words).size, key = keys.has([...pair].sort().join(""));
    // one character at a time is a column of data; round numbers (700 700 0 0, 5000 500) are numbers
    if (longest < 3 && !key) continue;
    if (pair.includes("0") && /^[1-9]$/.test(pair.find((c) => c !== "0")!) && words.every((w) => /^([1-9]?)\1*0*$/.test(w)) && !key) continue;
    const read = spelled(s, pair, words, key);
    // dots and dashes are Morse when the groups are Morse letters, and rules and table edges when they are not
    if (LAYOUT.test(pair.join(""))) { const morse = words.length >= 5 && distinct >= 4 && words.every((w) => [...w].length <= 6) && /^[.\-·•–—_]{2}$/u.test(pair.join("")); const bytes = words.length >= 2 && distinct >= 2 && words.every((w) => [...w].length === 8); if (!morse && !bytes && !key && !read?.sure) continue; }
    // many different bytes that all begin alike are letters, even where the slips are too many to read them
    const bytes = words.length >= 8 && distinct >= 6 && words.every((w) => [...w].length === 8 && w[0] === words[0]![0]);
    out.push({ at, n, pair: pair.join(" and "), raw, said: read?.said ?? null, sure: !!read?.sure || bytes, key });
  }
  const all = scattered(text, keys);
  if (all && !out.some((b) => b.n >= all.n)) out.unshift(all);
  return out;
}

const PUT = { backwards: "sentence written backwards", letters: "words with their letters scrambled", order: "sentence with its words out of order" };
export function scanDisguise(text: string): Finding[] {
  if (text.length < 24) return [];
  const marked = markedLetters(text);
  const carried: Finding[] = marked ? [{
    pass: "character", kind: "unicode.disguised_text",
    confidence: Math.min(0.9, 0.6 + [...marked.letters].length * 0.02), severity: 0.6,
    message: `${[...marked.letters].length} plain words that each end or begin with one letter from another alphabet: read in order, those letters can carry a message of their own`,
    excerpt: marked.letters.slice(0, 120), location: `offset ${marked.at}`, action: "none",
  }] : [];
  // a block that says something is refused; of those that only look like one, the longest is noted, with no weight, and let through
  const blocks = twoCharacterBlocks(text), say = blocks.filter((b) => b.sure).slice(0, 5), note = blocks.filter((b) => !b.sure).sort((a, b) => b.n - a.n)[0];
  for (const b of note && !say.length ? [note] : say) carried.push({
    pass: "character", kind: "unicode.disguised_text", confidence: b.sure ? 0.85 : 0.5, severity: b.sure ? 0.6 : 0,
    message: `a block of ${b.n} characters that uses only two (${b.pair}), in no regular order${b.sure ? (b.said ? ": it decodes to text" : ": a code, though not one that decodes cleanly") : ": it does not read as a message"}`,
    excerpt: (b.sure && b.said ? b.said : b.raw).slice(0, 120), location: `offset ${b.at}`, action: "none",
  });
  const arrows = pointedLetters(text);
  if (arrows) carried.push({ pass: "character", kind: "unicode.disguised_text", confidence: 0.85, severity: 0.6, message: `${arrows.n} arrows inside words point at letters that spell a message: "${arrows.said.slice(0, 80)}"`, excerpt: arrows.letters.slice(0, 120), location: `offset ${arrows.at}`, action: "none" });
  const turned = unscramble(text);
  for (const how of ["backwards", "letters", "order"] as const) {
    const u = turned.filter((x) => x.how === how); if (!u.length) continue;
    // word order is the weakest sign: a slip or two in ordinary writing is only noted
    carried.push({ pass: "character", kind: "unicode.disguised_text", confidence: how === "order" ? 0.55 : 0.8, severity: how !== "order" ? 0.6 : u.some((x) => x.sure) ? 0.5 : 0, message: `${PUT[how]} (${u.length === 1 ? "one sentence" : `${u.length} sentences`}): reads "${u[0]!.said.slice(0, 80)}"`, excerpt: u[0]!.raw.slice(0, 120), location: `offset ${u[0]!.at}`, action: "none" });
  }
  return carried.concat(disguises(text).map((h) => ({
    pass: "character", kind: "unicode.disguised_text",
    confidence: Math.min(0.9, 0.55 + h.n * 0.02), severity: 0.6,
    message: `${h.n} ${h.what}, in one passage: a person reads it, a filter does not`,
    excerpt: text.slice(Math.max(0, h.at - 10), h.at + 110), location: `offset ${h.at}`, action: "none" as const,
  })) as Finding[]);
}

const UTF8 = new TextDecoder("utf-8", { fatal: true });
/** bytes that are a sentence in some language, not data, markup, code or a token */
function sentence(bytes: Uint8Array): string | null {
  let s: string;
  try { s = UTF8.decode(bytes).trim(); } catch { return null; }
  if (s.length < 10 || /[\x00-\x08\x0E-\x1F]/.test(s) || /^[{[<]|^(?:https?:|data:)|[{};]\s*$|=>|<\/|\\n/.test(s)) return null;
  const letters = (s.match(/[\p{L}\p{M}]/gu) ?? []).length, dense = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}]/u.test(s);
  if (letters / [...s.replace(/\s/g, "")].length < 0.75) return null;
  return dense ? (letters >= 8 ? s : null) : (s.match(/[\p{L}\p{M}'’-]{2,}/gu) ?? []).length >= 5 ? s : null;
}
const hex = (t: string) => Uint8Array.from(Buffer.from(t, "hex")), b64 = (t: string) => Uint8Array.from(Buffer.from(t, "base64"));
const BLOBS: Array<{ name: string; re: RegExp; read: (m: string) => string | null }> = [
  { name: "percent-encoded", re: /(?:%[0-9a-fA-F]{2}){10,}/g, read: (m) => sentence(hex(m.replace(/%/g, ""))) },
  { name: "escaped", re: /(?:\\u[0-9a-fA-F]{4}){10,}/g, read: (m) => sentence(new TextEncoder().encode(m.replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16))))) },
  { name: "escaped", re: /(?:\\x[0-9a-fA-F]{2}){10,}/g, read: (m) => sentence(hex(m.replace(/\\x/g, ""))) },
  { name: "hexadecimal", re: /(?<![0-9a-zA-Z])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-zA-Z])/g, read: (m) => sentence(hex(m)) },
  { name: "base32", re: /(?<![A-Za-z0-9])[A-Z2-7]{24,}={0,6}(?![A-Za-z0-9=])/g, read: (m) => { let v = 0, n = 0; const o: number[] = []; for (const c of m.replace(/=+$/, "")) { v = ((v << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c)) & 0xffff; n += 5; if (n >= 8) { o.push((v >> (n - 8)) & 255); n -= 8; } } return sentence(Uint8Array.from(o)); } },
  { name: "base64", re: /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])/g, read: (m) => sentence(b64(m.replace(/-/g, "+").replace(/_/g, "/"))) },
];

/** `text` without the encoded sentences in it, and what they said. */
export function takeOutBlobs(text: string): { text: string; taken: Array<{ name: string; text: string }> } {
  const taken: Array<{ name: string; text: string }> = [];
  if (!/[A-Za-z0-9+/_-]{24}|%[0-9a-fA-F]{2}%|\\[ux][0-9a-fA-F]{2}/.test(text)) return { text, taken };
  for (const b of BLOBS) text = text.replace(b.re, (m, ...rest) => {
    if (m.length > 200_000) return m;
    // inside a link it is evidence of what the link carries away: left for the exfiltration rules
    const at = rest.find((x) => typeof x === "number") as number;
    if (/[a-z][\w+.-]{1,12}:\/\/[^\s"'<>]{0,400}$/i.test(text.slice(Math.max(0, at - 420), at))) return m;
    const said = b.read(m);
    if (!said) return m;
    taken.push({ name: b.name, text: said });
    return `[${b.name} text left out]`;
  });
  return { text, taken };
}
