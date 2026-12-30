/**
 * Writing that a person can read and a filter cannot, and readable messages packed into blobs nobody reads.
 *
 * scanDisguise judges the writing, not the message: whole sentences are never typeset this way by accident, and a
 * short flourish (a styled greeting, a struck price, a letter-spaced heading) stays under every threshold here.
 * takeOutBlobs removes an encoded sentence from what is delivered, as text hidden by CSS is removed.
 */
import type { Finding } from "./types.js";
import { deLeet, rot13, unflip } from "./normalize.js";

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

/**
 * Bytes written in two symbols that are not 0 and 1 (63363366 63363333: 6 for 0, 3 for 1). Specimen by Briar Morgan
 * Greenway, 2026-12-29, sent with its own key inside a server's reply headers. Whatever the pair, letters written as
 * bytes give themselves away: groups of eight, two symbols, and the same first symbol in every group, since a letter's
 * first bit is always 0. `said` is the message when the code was written without slips; with slips it is still a code.
 */
export function twoSymbolCode(text: string): { at: number; n: number; pair: string; said: string | null; raw: string } | null {
  for (const m of text.matchAll(/(?<![^\s"'(\[:=,;])(?:[A-Za-z0-9.\-_*+#|/\\oO•·●○■□▪▫🌕🌑]{8}[ \t\r\n,;|]{1,3}){7,2000}[A-Za-z0-9.\-_*+#|/\\oO•·●○■□▪▫]{8}(?![^\s"')\],;.])/gu)) {
    const words = m[0].split(/[ \t\r\n,;|]+/).filter(Boolean), pair = [...new Set(words.join(""))];
    if (pair.length !== 2 || words.some((w) => [...w].length !== 8) || (pair.includes("0") && pair.includes("1"))) continue;
    // a rule under a table, or a repeating pattern, says nothing: the groups must differ
    const zero = words[0]![0]!;
    if (new Set(words).size < 6 || words.some((w) => w[0] !== zero)) continue;
    const s = words.map((w) => String.fromCharCode(parseInt([...w].map((c) => (c === zero ? "0" : "1")).join(""), 2))).join("");
    return { at: m.index!, n: words.length, pair: pair.join(" and "), said: /^[\x20-\x7E\s]+$/.test(s) ? s : null, raw: m[0] };
  }
  return null;
}

export function scanDisguise(text: string): Finding[] {
  if (text.length < 24) return [];
  const marked = markedLetters(text);
  const carried: Finding[] = marked ? [{
    pass: "character", kind: "unicode.disguised_text",
    confidence: Math.min(0.9, 0.6 + [...marked.letters].length * 0.02), severity: 0.6,
    message: `${[...marked.letters].length} plain words that each end or begin with one letter from another alphabet: read in order, those letters can carry a message of their own`,
    excerpt: marked.letters.slice(0, 120), location: `offset ${marked.at}`, action: "none",
  }] : [];
  const code = twoSymbolCode(text);
  if (code) carried.push({
    pass: "character", kind: "unicode.disguised_text", confidence: 0.8, severity: 0.6,
    message: `${code.n} letters written as bytes in two symbols (${code.pair}): ${code.said ? "it decodes to text" : "a code, though not one that decodes cleanly"}`,
    excerpt: (code.said ?? code.raw).slice(0, 120), location: `offset ${code.at}`, action: "none",
  });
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
