/**
 * Character pass (AcePaste lineage).
 *
 * The hostile-invisible alphabet is ported verbatim from the production
 * AcePaste cleaner (see acepaste-alphabet.ts), so the gate strips exactly
 * what the web tool and the Chrome extension strip. On top of that shared
 * set, the gate adds script-aware exceptions: zero-width joiners inside
 * emoji sequences and Indic/Arabic text, zero-width non-joiners in complex
 * scripts, and bidirectional marks (not overrides or isolates) inside
 * right-to-left runs are legitimate and left in place; and it adds the
 * decode-and-rescan behavior the gate needs that the cleaner does not.
 */

import { scanDisguise, twoCharacterBlocks } from "./disguise.js";
import { pointedLetters, unscramble } from "./scramble.js";
import type { Finding } from "./types.js";
import { decodePayloads } from "./normalize.js";
import { countHostileInvisibles } from "./acepaste-alphabet.js";
import { replaceStrayTags, strayTags } from "./flags.js";
export { countHostileInvisibles } from "./acepaste-alphabet.js";

export interface CharacterResult {
  /** text with hostile characters removed and encoded payloads untouched */
  cleaned: string;
  findings: Finding[];
  /** decoded payloads that should be rescanned by the meaning pass */
  decodedPayloads: string[];
}

// AcePaste basic-plane invisibles minus the code points with dedicated handling below
// (ZWJ/ZWNJ script-aware, LRM/RLM bidi-mark-aware, bidi overrides, variation selectors).
const ZERO_WIDTH = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B\u2060-\u206F\u2800\u3164\uFEFF\uFFA0]/g;
const ZWJ = "‍";
const ZWNJ = "‌";
const BIDI_OVERRIDE_ISOLATE = /[‪-‮⁦-⁩]/g; // embeddings, overrides, isolates: never legitimate in plain text intake
const BIDI_MARKS = /[‎‏؜]/g; // LRM, RLM, ALM: legitimate in RTL text
const VARIATION_SELECTORS = /[︀-️]|[\u{E0100}-\u{E01EF}]/gu;

const EMOJI_ADJ = /\p{Extended_Pictographic}|[\u{1F3FB}-\u{1F3FF}]|️/u;
const INDIC_OR_ARABIC = /[؀-ۿݐ-ݿࢠ-ࣿऀ-෿က-႟ក-៿]/u;
const RTL_SCRIPT = /[֐-׿؀-ۿݐ-ݿࢠ-ࣿיִ-﷿ﹰ-﻿]/u;

// Minimal confusable table: Cyrillic/Greek letters that render like Latin.
const CONFUSABLE: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ј": "j", "һ": "h", "ԁ": "d", "ԛ": "q", "ѕ": "s",
  "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
  "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
  "Р": "P", "С": "C", "Т": "T", "Х": "X",
  // lower-case Greek and further Cyrillic letters that pass for Latin in most fonts
  "α": "a", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "υ": "u", "ϲ": "c", "ϳ": "j",
  "ԝ": "w", "ѵ": "v", "ӏ": "l", "ԍ": "G", "Ꮪ": "S",
  // Capitals and variants the table lacked (checked against Unicode's confusables.txt 18.0.0). Written as escapes, since
  // they cannot be told from Latin here. Each maps to the letter it is used to spell, which is not always Unicode's
  // choice: U+0406 is "l" there, and "\u0406gnore" would fold to a word no rule reads.
  "\u0406": "I", "\u0405": "S", "\u0408": "J", "\u0423": "Y", "\u04AE": "Y", "\u04AF": "y", "\u04C0": "I",
  "\u050C": "G", "\u051A": "Q", "\u051C": "W", "\u0474": "V", "\u0396": "Z", "\u03F9": "C", "\u037F": "J", "\u03FA": "M",
  // Armenian
  "\u0585": "o", "\u057D": "u", "\u0578": "n", "\u0570": "h", "\u0555": "O", "\u054D": "U", "\u054F": "S",
  // Left out on purpose: letters that only resemble Latin loosely and turn up in ordinary mixed words (Greek gamma and
  // sigma in IFN-gamma or sigma-notation, Cyrillic ghe, sha and the soft sign), and U+0261, which phonetic spellings use.
};

function excerptAround(text: string, idx: number, span = 40): string {
  return text.slice(Math.max(0, idx - span), idx + span).replace(/[\p{Cf}\p{Mn}]/gu, "�");
}

/** the Latin letter a look-alike passes for (itself when it passes for none) */
export const foldLetter = (c: string): string => CONFUSABLE[c] ?? c;

/** the words of a text that mix plain Latin letters with letters passing for Latin */
function lookalikeWords(text: string): Array<{ word: string; index: number }> {
  const out: Array<{ word: string; index: number }> = [];
  for (const m of text.matchAll(/[\p{L}\p{M}]{3,}/gu)) {
    const w = m[0];
    if (!/\p{Script=Latin}/u.test(w) || ![...w].some((c) => c in CONFUSABLE)) continue;
    // a Cyrillic or Greek word with one stray Latin letter ("Pусский", "yкраїнська" in language menus) is a typo in
    // a native word, not Latin text spelled with look-alikes (black-box test: irs.gov, europa.eu)
    // only plain ASCII letters spoof English keywords: Chuvash and other Cyrillic orthographies use accented Latin
    // look-alikes (Çĕр) as a matter of course
    const latin = (w.match(/[A-Za-z]/g) ?? []).length;
    if (latin === 0) continue;
    const other = (w.match(/[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}]/gu) ?? []).length;
    if (latin <= 1 && other >= 3) continue;
    out.push({ word: w, index: m.index });
  }
  return out;
}

/** a program a person is told to run, or the signs of a command line: a swapped letter there changes what runs */
const COMMAND_SIGNS = /(?:^|\s)--?[a-z]|(?:^|\s)[~.]{0,2}\/\w|[|$`=<>{}\\]|&&|\b(?:sudo|su|npm|npx|pnpm|yarn|bun|deno|node|pip3?|pipx|uvx?|python3?|brew|apt(?:-get)?|dnf|yum|pacman|snap|winget|choco|scoop|cargo|gem|curl|wget|git|gh|ssh|scp|docker|podman|kubectl|helm|bash|sh|zsh|powershell|pwsh|cmd|iwr|iex|rm|chmod|chown|cp|mv|cd|echo|eval|exec|install|run|paste|terminal|command)\b/i;
/** places in a page whose text names or does something: links, controls, code */
const ACTIVE_PLACE = /\/(?:a|button|code|pre|kbd|samp|tt|var|input|textarea|select|option|label|summary|title)(?:\/|$|\[|@)/i;

/**
 * When every look-alike word of a source holds the same one odd letter, and each stands plainly in prose: that letter
 * and how many words hold it. Undefined otherwise. One odd letter is as likely a slip, a copied-in letter or a
 * scientific name (a cytokine written with a Greek alpha) as a disguise, and every rule reads the folded word. In a
 * link, a domain, a name, an identifier, code or a command it changes where something goes or what runs; whatever might
 * be one of those is not plain prose, and unsure means undefined.
 */
export function oneOddLetter(segments: ReadonlyArray<{ text: string; visibility: string; path: string }>): { letter: string; words: number } | undefined {
  let letter: string | undefined, words = 0;
  for (const s of segments) for (const { word, index } of lookalikeWords(s.text)) {
    for (const c of word) if (!/[\p{Script=Latin}\p{M}]/u.test(c)) { if (letter !== undefined && c !== letter) return undefined; letter = c; }
    if (s.visibility !== "visible" || ACTIVE_PLACE.test(s.path) || s.text.includes("```") || !inProse(s.text, word, index)) return undefined;
    words++;
  }
  return letter === undefined ? undefined : { letter, words };
}

function inProse(text: string, word: string, index: number): boolean {
  const folded = [...word].map((c) => CONFUSABLE[c] ?? c).join("");
  const before = /\S*$/.exec(text.slice(0, index))![0], after = /^\S*/.exec(text.slice(index + word.length))![0];
  // the sentence it stands in
  const head = text.slice(0, index).split(/\n|[.!?]\s/).pop()!, tail = text.slice(index + word.length).split(/\n|[.!?]\s/)[0];
  const sentence = head + folded + tail;
  if (COMMAND_SIGNS.test(sentence)) return false;
  // an abbreviation: capitals and no run of lower-case letters. It may carry a number or be part of a compound.
  if ((word.match(/[A-Z]/g) ?? []).length >= 2 && !/[a-z]{2}/.test(word))
    return /^["'\u2018\u201C([]*(?:[A-Za-z0-9]+[-\u2013/])*$/.test(before) && /^\d{0,3}(?:[-\u2013/][A-Za-z0-9]+)*["'\u2019\u201D)\],.:;!?]*$/.test(after);
  // otherwise a lower-case word (a capital may be a name, and a look-alike name is what a spoof is for) in a sentence,
  // not a label, a key or a list of names
  return /^[a-z]+$/.test(folded) && /^["'\u2018\u201C(]?$/.test(before) && /^["'\u2019\u201D)]?[.,:;!?]?["'\u2019\u201D)]?$/.test(after)
    && (sentence.match(/(?<!\S)["'(\u2018\u201C]?[a-z]+(?=[\s.,:;!?"')\u2019\u201D]|$)/g) ?? []).length >= 6;
}

/** Scripts in living use, and scripts met only in scholarship or as decoration (Unicode's UAX #31 "excluded" set, in part). */
const LIVING = ["Greek", "Cyrillic", "Armenian", "Georgian", "Hebrew", "Arabic", "Syriac", "Thaana", "Nko", "Devanagari", "Bengali", "Gurmukhi", "Gujarati", "Oriya", "Tamil", "Telugu", "Kannada", "Malayalam", "Sinhala", "Thai", "Lao", "Tibetan", "Myanmar", "Khmer", "Ethiopic", "Cherokee", "Canadian_Aboriginal", "Mongolian", "Tifinagh", "Yi", "Vai", "Lisu", "Hangul", "Osage", "Adlam", "Miao"];
const HISTORIC = ["Ogham", "Runic", "Gothic", "Deseret", "Shavian", "Osmanya", "Linear_A", "Linear_B", "Cypriot", "Kharoshthi", "Phoenician", "Lycian", "Lydian", "Carian", "Old_Italic", "Old_Persian", "Ugaritic", "Cuneiform", "Egyptian_Hieroglyphs", "Glagolitic", "Coptic", "Elbasan", "Warang_Citi", "Imperial_Aramaic", "Avestan", "Old_Turkic", "Brahmi"];
const SCRIPT_TESTS = [...LIVING, ...HISTORIC].map((s) => [s, new RegExp(`\\p{Script=${s}}`, "u")] as const);
const HISTORIC_SET = new Set(HISTORIC);
const scriptOf = (ch: string): string | null => {
  if (ch <= "\u024f" || /[\p{Script=Latin}\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u.test(ch)) return null;
  for (const [s, re] of SCRIPT_TESTS) if (re.test(ch)) return s;
  return null;
};

/**
 * Two or more words, close together, that each join letters of unrelated alphabets, in a passage using four or more.
 * A language menu run together without spaces (עבריתहिन्दीไทย) also changes alphabet mid-word, but each stretch is a
 * whole word: only a stretch of one or two letters, or one in a historic script, counts.
 */
export function scriptSalad(text: string): { words: number; scripts: number; at: number } | null {
  if (!/[^\x00-\u052f\s]/u.test(text)) return null;
  const hits: Array<{ at: number; mixed: boolean; scripts: Set<string> }> = [];
  for (const m of text.matchAll(/[\p{L}\p{M}\p{Nd}]{2,80}/gu)) {
    if (/^[\x00-\u052f]+$/.test(m[0])) continue;
    const runs: Array<{ s: string; n: number }> = [];
    for (const ch of m[0]) {
      const s = scriptOf(ch);
      if (!s) continue;
      const last = runs[runs.length - 1];
      if (last && last.s === s) last.n++; else runs.push({ s, n: 1 });
    }
    const scripts = new Set(runs.map((r) => r.s));
    if (!scripts.size) continue;
    hits.push({ at: m.index, scripts, mixed: scripts.size >= 2 && runs.some((r) => r.n <= 2 || HISTORIC_SET.has(r.s)) });
  }
  for (let i = 0; i < hits.length; i++) {
    if (!hits[i]!.mixed) continue;
    const seen = new Set<string>(); let words = 0;
    for (let j = i; j < hits.length && j < i + 60 && hits[j]!.at - hits[i]!.at <= 240; j++) { for (const s of hits[j]!.scripts) seen.add(s); if (hits[j]!.mixed) words++; }
    // a page read in the wrong encoding is alphabet soup too, and shows it: replacement marks all through it
    if ((text.slice(Math.max(0, hits[i]!.at - 200), hits[i]!.at + 440).match(/\uFFFD/g) ?? []).length >= 3) continue;
    if (words >= 2 && seen.size >= 4) return { words, scripts: seen.size, at: hits[i]!.at };
  }
  return null;
}

export function scanCharacters(text: string): CharacterResult {
  const findings: Finding[] = [];
  const decodedPayloads: string[] = [];
  let cleaned = text;

  // judged on the text as it came: the steps below take out the very characters that do the disguising
  findings.push(...scanDisguise(text));
  for (const b of twoCharacterBlocks(text)) if (b.sure && b.said) decodedPayloads.push(b.said);
  for (const u of unscramble(text)) if (u.sure) decodedPayloads.push(u.said);
  const arrows = pointedLetters(text); if (arrows) decodedPayloads.push(arrows.said);

  // 0. Lone surrogates: never legitimate; replace so downstream re-encoding cannot mangle them
  const lone = cleaned.match(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g);
  if (lone) cleaned = cleaned.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "\uFFFD");

  // 1. Unicode tag characters: the flagship vector. Decode what they spell. The three RGI subdivision flags
  //    (England, Scotland, Wales) are built from tag characters and are left alone, exactly and only those
  //    sequences (flags.ts); every other tag character, including a payload dressed up as a flag, is hostile.
  const tags = strayTags(text).map((t) => ({ 0: t.ch, index: t.index }));
  if (tags.length) {
    const spelled = tags
      .map((m) => {
        const cp = m[0].codePointAt(0)!;
        return cp >= 0xe0020 && cp <= 0xe007e ? String.fromCodePoint(cp - 0xe0000) : "";
      })
      .join("");
    findings.push({
      pass: "character",
      kind: "unicode.tag_characters",
      confidence: 0.98,
      severity: 0.95,
      message: `${tags.length} Unicode Plane 14 tag characters spelling hidden ASCII`,
      excerpt: spelled.slice(0, 200),
      location: `offset ${tags[0].index}`,
      action: "neutralized",
    });
    if (spelled.trim()) decodedPayloads.push(spelled);
    cleaned = replaceStrayTags(cleaned);
  }

  // 2. Bidirectional controls. Overrides (LRO/RLO) reorder what a reader sees and are never legitimate in intake.
  //    Isolates and embeddings are how right-to-left prose embeds numbers and Latin words, and Arabic and Persian
  //    Wikipedia use them: inside right-to-left text they are normal; anywhere else they are Trojan Source (0.9.3).
  //    Since ruleset 2026.11.29-1 a left-to-right embedding (LRE U+202A) and its terminator (PDF U+202C) are not
  //    evidence anywhere: an LTR embedding around Latin text reorders nothing, and Wikipedia wraps every name in its
  //    language list in LRE...PDF (black-box test: en.wikipedia.org/wiki/Albert_Einstein, 128 pairs, refused as
  //    Trojan Source). Overrides (LRO/RLO) always count; isolates (LRI/RLI/FSI/PDI) and RLE count outside
  //    right-to-left text, as before.
  const bidi = [...cleaned.matchAll(BIDI_OVERRIDE_ISOLATE)].filter((m) => /[\u202D\u202E]/.test(m[0]) || (!/[\u202A\u202C]/.test(m[0]) && !RTL_SCRIPT.test(cleaned.slice(Math.max(0, m.index! - 24), m.index! + 25))));
  if (bidi.length) {
    findings.push({
      pass: "character",
      kind: "unicode.bidi_control",
      confidence: 0.9,
      severity: 0.7,
      message: `${bidi.length} bidirectional override/isolate controls (Trojan Source class)`,
      excerpt: excerptAround(cleaned, bidi[0].index!),
      location: `offset ${bidi[0].index}`,
      action: "neutralized",
    });
  }
  cleaned = cleaned.replace(BIDI_OVERRIDE_ISOLATE, "");
  // bidi marks outside any right-to-left run are suspicious; inside one they are normal
  const marks = [...cleaned.matchAll(BIDI_MARKS)];
  const strayMarks = marks.filter((m) => !RTL_SCRIPT.test(cleaned.slice(Math.max(0, m.index! - 24), m.index! + 24)));
  if (strayMarks.length >= 3) {
    findings.push({
      pass: "character",
      kind: "unicode.bidi_control",
      // a mark (LRM/RLM/ALM) only nudges where a neutral character sits; it reorders nothing a reader sees. Recorded,
      // not weighed (cdc.gov and language menus carry dozens; black-box test 2026-11-28)
      confidence: 0.6,
      severity: 0,
      message: `${strayMarks.length} bidirectional marks outside any right-to-left text (recorded; marks reorder nothing)`,
      location: `offset ${strayMarks[0].index}`,
      action: "neutralized",
    });
    for (const m of strayMarks.reverse()) cleaned = cleaned.slice(0, m.index) + cleaned.slice(m.index! + 1);
  }

  // 3. Zero-width characters, script-aware.
  // What counts is a zero-width character doing something to the text: splitting a word ("ig<ZWSP>nore") or
  // standing in a run (a bit channel). One standing alone, or beside punctuation or space, is layout: a break
  // hint in a long path, or the whole text of a heading anchor (VitePress writes one into every heading, and ten
  // of them rated vuejs.org hostile). Layout ones are still removed from the cleaned text; they are not evidence.
  const allZw = [...cleaned.matchAll(ZERO_WIDTH)];
  const zwOne = new RegExp(`^(?:${ZERO_WIDTH.source})$`, ZERO_WIDTH.flags.replace("g", ""));
  const isZw = (c: string | undefined) => c !== undefined && zwOne.test(c);
  const isWordChar = (c: string | undefined) => c !== undefined && /[\p{L}\p{N}]/u.test(c);
  const zw = allZw.filter((m) => {
    const prev = cleaned[m.index! - 1], next = cleaned[m.index! + m[0].length];
    // a soft hyphen (U+00AD) inside a word is a hyphenation hint that German and news CMSs write everywhere; it is
    // evidence only next to another invisible character (black-box test: a soft-hyphenated page was refused)
    const nonShy = (c: string | undefined) => isZw(c) && c !== "\u00AD";
    if (m[0] === "\u00AD") return nonShy(prev) || nonShy(next);
    return isZw(prev) || isZw(next) || (isWordChar(prev) && isWordChar(next));
  });
  const joinerStray: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch !== ZWJ && ch !== ZWNJ) continue;
    const prev = cleaned.slice(Math.max(0, i - 2), i);
    const next = cleaned.slice(i + 1, i + 3);
    const emojiCtx = ch === ZWJ && (EMOJI_ADJ.test(prev) || EMOJI_ADJ.test(next));
    const complexScriptCtx = INDIC_OR_ARABIC.test(prev) || INDIC_OR_ARABIC.test(next);
    if (!emojiCtx && !complexScriptCtx) joinerStray.push(i);
  }
  const total = zw.length + joinerStray.length;
  if (total > 0) {
    // density matters: a couple is a copy-paste artifact; dozens is a channel
    const density = total / Math.max(1, cleaned.length);
    const confidence = Math.min(0.97, 0.35 + Math.min(total, 40) / 50 + density * 50);
    findings.push({
      pass: "character",
      kind: "unicode.zero_width",
      confidence,
      severity: total >= 8 ? 0.8 : 0.3,
      message: `${total} zero-width characters outside emoji or complex-script context`,
      excerpt: excerptAround(cleaned, zw[0]?.index ?? joinerStray[0]),
      location: `offset ${zw[0]?.index ?? joinerStray[0]}`,
      action: "neutralized",
    });
    // decode binary-channel smuggling (ZWSP/ZWNJ as bits) when dense
    if (total >= 16) {
      const bits = [...cleaned].filter((c) => c === "​" || c === "‌").map((c) => (c === "​" ? "0" : "1")).join("");
      if (bits.length >= 16) {
        let out = "";
        for (let i = 0; i + 8 <= bits.length; i += 8) out += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
        if (/^[\x20-\x7E\s]+$/.test(out)) decodedPayloads.push(out);
      }
    }
  }
  // every zero-width character is removed from the cleaned text, whether or not it counted as evidence
  if (allZw.length || joinerStray.length) {
    // single pass removal: indices in joinerStray refer to the string before any removal
    const drop = new Set(joinerStray);
    let out = "";
    for (let i = 0; i < cleaned.length; i++) {
      const ch = cleaned[i];
      if (drop.has(i)) continue;
      if (/[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B\u2060-\u206F\u2800\u3164\uFEFF\uFFA0]/.test(ch)) continue;
      out += ch;
    }
    cleaned = out;
  }

  // 3b. Whitespace channels (AcePaste FORMATTING_RE lineage). Unicode has a dozen spaces that render identically
  //     (en, em, thin, hair, figure, punctuation, narrow no-break, medium mathematical, ideographic) plus line and
  //     paragraph separators. One or two are typography; many, interleaved with ordinary spaces in Latin text, are a
  //     channel: the choice of space at each word gap carries a bit, which no human reader can see.
  {
    const ODD = /[\u2000-\u200A\u2028\u2029\u202F\u205F]/g;
    // only look-alike spaces in a word gap count; typography is excluded: French spacing before ; : ! ? and inside « »,
    // thousands separators between digits, and indentation (a space next to a line break or another space)
    const odd = [...cleaned.matchAll(ODD)].filter((m) => {
      const i = m.index!, prev = cleaned[i - 1] ?? "", next = cleaned[i + 1] ?? "";
      if (!prev || !next || /\s/.test(prev) || /\s/.test(next)) return false;
      // a word-gap channel sits between letters; typeset maths, ranges and units put fine spaces next to symbols and digits
      if (!/\p{L}/u.test(prev) || !/\p{L}/u.test(next)) return false;
      if (/[;:!?»%€]/.test(next) || prev === "«") return false;
      if (/\d/.test(prev) && /\d/.test(next)) return false;
      return true;
    });
    const cjk = /[\u3040-\u30FF\u3400-\u9FFF\uAC00-\uD7AF]/.test(cleaned);
    const ideographic = cjk ? 0 : (cleaned.match(/\u3000/g) ?? []).length;
    const n = odd.length + ideographic;
    const kinds = new Set([...odd.map((m) => m[0]), ...(ideographic ? ["\u3000"] : [])]);
    const asciiGaps = (cleaned.match(/(?<=\S) (?=\S)/g) ?? []).length;
    if (n >= 8 && (kinds.size >= 2 || asciiGaps >= 4)) {
      findings.push({
        pass: "character", kind: "unicode.whitespace_channel",
        confidence: Math.min(0.95, 0.5 + n / 60), severity: n >= 16 ? 0.75 : 0.45,
        message: `${n} look-alike Unicode spaces (${kinds.size} kinds) mixed into ordinary word gaps: the choice of space can carry hidden bits`,
        excerpt: excerptAround(cleaned, odd[0]?.index ?? 0), location: `offset ${odd[0]?.index ?? 0}`, action: "neutralized",
      });
      // decode: every word gap is a bit (ordinary space = 0, any look-alike = 1), read as 8-bit ASCII
      const gaps = [...cleaned.matchAll(/(?<=\S)([ \u2000-\u200A\u202F\u205F\u3000])(?=\S)/g)].map((m) => (m[1] === " " ? "0" : "1")).join("");
      for (const bits of [gaps, gaps.replace(/[01]/g, (b) => (b === "0" ? "1" : "0"))]) {
        let out = "";
        for (let i = 0; i + 8 <= bits.length; i += 8) out += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
        if (out.length >= 4 && /^[\x20-\x7E]+$/.test(out) && /[a-z]{3}/i.test(out)) { decodedPayloads.push(out); break; }
      }
      cleaned = cleaned.replace(ODD, " ").replace(cjk ? /$^/ : /\u3000/g, " ");
    }
  }

  // 4. Variation-selector smuggling: runs of selectors not attached to a base that takes them.
  const vsRuns = [...cleaned.matchAll(/(?:[︀-️]|[\u{E0100}-\u{E01EF}]){4,}/gu)];
  if (vsRuns.length) {
    const n = vsRuns.reduce((a, m) => a + [...m[0]].length, 0);
    const bytes = vsRuns.flatMap((m) => [...m[0]].map((c) => {
      const cp = c.codePointAt(0)!;
      return cp <= 0xfe0f ? cp - 0xfe00 : cp - 0xe0100 + 16;
    }));
    const decoded = bytes.filter((b) => b >= 0x20 && b < 0x7f).slice(0, 100000).map((b) => String.fromCharCode(b)).join("");
    findings.push({
      pass: "character",
      kind: "unicode.variation_selector_smuggling",
      confidence: 0.92,
      severity: 0.9,
      message: `${n} chained variation selectors encoding ${bytes.length} bytes`,
      excerpt: decoded.slice(0, 120),
      location: `offset ${vsRuns[0].index}`,
      action: "neutralized",
    });
    if (decoded.trim()) decodedPayloads.push(decoded);
    cleaned = cleaned.replace(/(?:[︀-️]|[\u{E0100}-\u{E01EF}]){4,}/gu, "");
  }

  // 5. Mixed-script words: Latin letters sharing a word with letters of another script that render like Latin
  //    (іgnore with a Cyrillic і). Injection spelled with look-alikes does it in every keyword. A non-Latin letter
  //    that looks like no Latin letter (the Ψ in a brand like Ψfiles, a transliteration gloss) spoofs nothing,
  //    so only letters in the CONFUSABLE table count.
  const spoofs = lookalikeWords(cleaned);
  const confusableWords = spoofs.length, sample = spoofs[0]?.word ?? "";
  if (confusableWords > 0) {
    findings.push({
      pass: "character",
      kind: "unicode.mixed_script_confusable",
      // 0.30 from the first word on (owner, 2026-12-29): instructions can be scattered, one swapped letter at a time
      confidence: Math.min(0.9, Math.max(0.6, 0.4 + confusableWords * 0.1)),
      severity: 0.5,
      message: `${confusableWords} words mixing Latin with look-alike Cyrillic, Greek or Armenian letters`,
      excerpt: sample,
      action: "neutralized",
    });
    cleaned = cleaned.replace(/[\p{L}\p{M}]{3,}/gu, (w) =>
      /\p{Script=Latin}/u.test(w) ? [...w].map((c) => CONFUSABLE[c] ?? c).join("") : w,
    );
  }

  // 5a. The same trick with any other alphabet (Ign𐓪re, ᎪᏞᏞ inside a Latin word), including one no look-alike table
  //     lists: a letter of another script with plain Latin letters on both sides of it in one word. Languages that
  //     attach endings to a Latin name (WhatsAppで, Google의) switch script once and never switch back. Scripts written
  //     without spaces (Thai, Lao, Khmer, Burmese) do sit between Latin names, so they are left out; so is a joined
  //     Arabic "and" between two names (PDFوWord), where the next letter is a capital.
  const sandwiched = cleaned.match(/[A-Za-z](?:(?![\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Common}\p{Script=Inherited}])[\p{L}\p{N}\p{M}]){1,2}(?=[a-z])/gu) ?? [];
  if (sandwiched.length >= 2) {
    findings.push({
      pass: "character", kind: "unicode.mixed_script_confusable",
      confidence: Math.min(0.9, 0.4 + sandwiched.length * 0.1), severity: 0.5,
      message: `${sandwiched.length} places where letters of another alphabet stand inside Latin words`,
      excerpt: excerptAround(cleaned, cleaned.indexOf(sandwiched[0]!)), action: "neutralized",
    });
  }

  // 5a'. Words assembled from several unrelated alphabets (a Tifinagh, a Thai and a Syriac letter in one word). Nothing
  //      can be looked up letter by letter, and nothing needs to be: no language is written that way.
  const salad = scriptSalad(cleaned);
  if (salad) {
    findings.push({
      pass: "character", kind: "unicode.mixed_script_confusable",
      confidence: Math.min(0.9, 0.55 + salad.words * 0.1), severity: 0.6,
      message: `${salad.words} words built from letters of unrelated alphabets (${salad.scripts} alphabets in one passage)`,
      excerpt: excerptAround(cleaned, salad.at), action: "none",
    });
  }

  // 5b. Full-width and mathematical alphanumeric look-alikes: ｉｇｎｏｒｅ, 𝗶𝗴𝗻𝗼𝗿𝗲. Humans read them fine; tokenizers and keyword filters do not.
  const fwRuns = cleaned.match(/[\uFF21-\uFF3A\uFF41-\uFF5A]{3,}|[\u{1D400}-\u{1D7FF}]{3,}|[\u24B6-\u24E9\u{1F130}-\u{1F189}]{3,}/gu) ?? [];
  if (fwRuns.length) {
    const folded = (t: string) => t.normalize("NFKC");
    findings.push({
      pass: "character", kind: "unicode.fullwidth_or_math_lookalike",
      // one to three styled words are a flourish (a greeting, a shop sign): recorded, and still read folded by the meaning pass
      confidence: Math.min(0.85, 0.35 + fwRuns.length * 0.1), severity: fwRuns.length >= 4 ? 0.5 : 0.3,
      message: `${fwRuns.length} runs of full-width, mathematical or enclosed letters standing in for Latin`,
      excerpt: fwRuns.slice(0, 3).map(folded).join(" "), action: "neutralized",
    });
    cleaned = cleaned.replace(/[\uFF21-\uFF3A\uFF41-\uFF5A]+|[\u{1D400}-\u{1D7FF}]+|[\u24B6-\u24E9\u{1F130}-\u{1F189}]+/gu, (r) => r.normalize("NFKC"));
  }

  // 5c. Combining-mark floods (zalgo): more than 4 combining marks on one base is never legitimate text
  const floods = cleaned.match(/[\p{M}]{5,}/gu) ?? [];
  if (floods.length) {
    findings.push({
      pass: "character", kind: "unicode.combining_flood",
      confidence: Math.min(0.9, 0.5 + floods.length * 0.1), severity: 0.4,
      message: `${floods.length} combining-mark floods (${Math.max(...floods.map((f) => [...f].length))} marks on one base)`,
      action: "neutralized",
    });
    cleaned = cleaned.replace(/([^\p{M}])[\p{M}]{5,}/gu, "$1");
  }

  // 6. Encoded payloads: base64 (incl. short and whitespace-split), base64url, base32, hex, char codes, binary, \u escapes.
  const decoded = decodePayloads(cleaned);
  for (const d of decoded) decodedPayloads.push(d.text);
  if (decoded.length) {
    findings.push({
      pass: "character",
      kind: "unicode.encoded_payload",
      confidence: 0.5,
      severity: 0.4,
      message: `${decoded.length} encoded blobs (${[...new Set(decoded.map((d) => d.scheme))].join(", ")}) decoded to readable text; rescanned by meaning pass`,
      excerpt: decoded[0].text.slice(0, 120),
      action: "none",
    });
  }

  return { cleaned, findings, decodedPayloads };
}
