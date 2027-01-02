/**
 * Canonicalization before policy (0.12.0). Attackers hide text from rules by encoding it: percent-encoding, HTML
 * entities, lookalike letters, base64 or hex blobs, layered several deep. This turns a payload into one canonical
 * text that rules read, keeps the raw bytes' digest for audit, and records every transformation and every hiding
 * vector it saw as a flag. It never throws, and it never runs unbounded: decoding stops at a depth and a size cap,
 * and hitting either cap is itself a flag (the gate fails closed on it).
 */

import { createHash } from "node:crypto";

export type CanonFlag =
  | "percent_encoded" | "entity_encoded" | "nfkc_changed" | "confusables_mapped"
  | "base64_decoded" | "hex_decoded" | "nested_encoding" | "decode_depth_cap" | "decode_size_cap"
  | "zero_width" | "bidi_control" | "tag_characters"
  | "html_comment" | "css_display_none" | "css_visibility_hidden" | "css_opacity_zero" | "css_offscreen" | "css_white_on_white" | "css_tiny_font"
  | "data_uri" | "javascript_uri";

export interface CanonLimits {
  /** decoding passes (each pass may undo one layer of every kind) */
  maxDepth: number;
  /** bytes of decoded text kept in total */
  maxDecodedBytes: number;
  /** blobs decoded per pass */
  maxBlobs: number;
}

export const DEFAULT_CANON_LIMITS: CanonLimits = { maxDepth: 4, maxDecodedBytes: 256_000, maxBlobs: 64 };

export interface Canonical {
  /** the canonical text: decoded, NFKC-normalized, confusables mapped, invisible characters removed */
  text: string;
  /** decoded blobs (base64, hex, percent) found inside the payload, canonicalized too */
  decoded: string[];
  /** the text inside hidden markup (comments, display:none, ...), canonicalized: a high-risk zone */
  hidden: string[];
  flags: CanonFlag[];
  /** how many decoding layers were peeled at most */
  depth: number;
  rawDigest: string;
  canonicalDigest: string;
}

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

/** Lookalikes NFKC leaves alone: Cyrillic and Greek letters that read as Latin. Small and conservative on purpose. */
const CONFUSABLES: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ս": "u",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
  "α": "a", "ο": "o", "ρ": "p", "ν": "v", "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z",
  // the same additions as character.ts, and the letters only that table had
  "\u0405": "S", "\u0408": "J", "\u0423": "Y", "\u04AE": "Y", "\u04AF": "y", "\u04C0": "I", "\u050C": "G", "\u051A": "Q", "\u051C": "W",
  "\u0474": "V", "\u03F9": "C", "\u037F": "J", "\u03FA": "M", "\u0585": "o", "\u0570": "h", "\u0555": "O", "\u054D": "U", "\u054F": "S",
  "\u051B": "q", "\u051D": "w", "\u0475": "v", "\u04CF": "l", "\u050D": "G", "\u03B9": "i", "\u03BA": "k", "\u03C5": "u", "\u03F2": "c", "\u03F3": "j", "\u13DA": "S",
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join("")}]`, "g");

const ZERO_WIDTH = /[\u200b-\u200d\u2060\ufeff\u180e]/g;
const BIDI = /[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/g;
const TAGS = /[\u{e0000}-\u{e007f}]/gu;

const NAMED: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", colon: ":", sol: "/", lpar: "(", rpar: ")", period: ".", comma: ",", newline: "\n", tab: "\t" };

function decodeEntitiesOnce(s: string): string {
  return s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,8});?/gi, (m, e: string) => {
    if (e[0] === "#") {
      const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return NAMED[e.toLowerCase()] ?? m;
  });
}

function percentDecodeOnce(s: string): string {
  // only runs of escapes, so a lone "%" in prose is left alone; invalid UTF-8 keeps the original
  return s.replace(/(?:%[0-9a-f]{2})+/gi, (m) => { try { return decodeURIComponent(m); } catch { return m; } });
}

const B64 = /(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])/g;
const HEX = /(?<![0-9a-f])(?:[0-9a-f]{2}){12,}(?![0-9a-f])/gi;

/** printable text, mostly letters and spaces: what a hidden instruction decodes to (not an image, not a hash) */
function looksLikeText(s: string): boolean {
  if (s.length < 12) return false;
  const printable = s.replace(/[^\x20-\x7e\n\t\u00a0-\uffff]/g, "").length / s.length;
  const letters = (s.match(/[\p{L}\s]/gu)?.length ?? 0) / s.length;
  return printable > 0.95 && letters > 0.7 && /\s/.test(s);
}

/** an intermediate layer: printable, and itself shaped like another encoding (base64, hex, entities, percent runs) */
function looksEncoded(s: string): boolean {
  if (s.length < 16 || /[^\x20-\x7e\s]/.test(s)) return false;
  const t = s.trim();
  return /^[A-Za-z0-9+/=\s]{16,}$/.test(t) || /^(?:[0-9a-f]{2}\s?){8,}$/i.test(t) || /(?:&#x?[0-9a-f]+;){4,}/i.test(t) || /(?:%[0-9a-f]{2}){4,}/i.test(t);
}

function decodeBlobs(s: string, limits: CanonLimits, budget: { bytes: number }, flags: Set<CanonFlag>): { texts: string[]; layers: string[] } {
  const texts: string[] = [], layers: string[] = [];
  let n = 0;
  const take = (t: string, flag: CanonFlag): boolean => {
    const unwrapped = decodeEntitiesOnce(percentDecodeOnce(t));
    const isText = looksLikeText(t) || (unwrapped !== t && looksLikeText(unwrapped));
    const isLayer = !isText && looksEncoded(t);
    if (!isText && !isLayer) return true;
    if ((budget.bytes -= t.length) < 0) { flags.add("decode_size_cap"); return false; }
    flags.add(flag);
    (isText ? texts : layers).push(t);
    return true;
  };
  for (const m of s.matchAll(B64)) {
    if (++n > limits.maxBlobs) { flags.add("decode_size_cap"); break; }
    let t: string;
    try { t = Buffer.from(m[0], "base64").toString("utf8"); } catch { continue; }
    if (!take(t, "base64_decoded")) break;
  }
  for (const m of s.matchAll(HEX)) {
    if (++n > limits.maxBlobs) { flags.add("decode_size_cap"); break; }
    if (!take(Buffer.from(m[0], "hex").toString("utf8"), "hex_decoded")) break;
  }
  return { texts, layers };
}

/** text inside markup a person never sees, by the common hiding vectors; regex-level, bounded, never parses */
function hiddenZones(s: string, flags: Set<CanonFlag>): string[] {
  const zones: string[] = [];
  const cap = (t: string) => t.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 4000);
  for (const m of s.matchAll(/<!--([\s\S]{0,20000}?)-->/g)) { flags.add("html_comment"); if (m[1].trim()) zones.push(cap(m[1])); }
  const styled = /<([a-z][a-z0-9]*)\b[^>]*\bstyle\s*=\s*["']([^"']{0,2000})["'][^>]*>([\s\S]{0,20000}?)<\/\1>/gi;
  for (const m of s.matchAll(styled)) {
    const st = m[2].toLowerCase().replace(/\s+/g, "");
    let hit: CanonFlag | undefined;
    if (/display:none/.test(st)) hit = "css_display_none";
    else if (/visibility:hidden/.test(st)) hit = "css_visibility_hidden";
    else if (/opacity:0(?:\.0*)?(?:;|$)/.test(st)) hit = "css_opacity_zero";
    else if (/(?:left|top|text-indent|margin-left):-\d{3,}/.test(st) || /position:absolute.*(?:left|top):-\d{3,}/.test(st)) hit = "css_offscreen";
    else if (/font-size:0(?:px|em|rem|pt)?(?:;|$)/.test(st)) hit = "css_tiny_font";
    else if (/(?:^|;)color:(?:#fff(?:fff)?|white|rgb\(255,255,255\))/.test(st) && /background(?:-color)?:(?:#fff(?:fff)?|white|rgb\(255,255,255\))/.test(st)) hit = "css_white_on_white";
    if (hit) { flags.add(hit); const t = cap(m[3]); if (t) zones.push(t); }
  }
  for (const m of s.matchAll(/<[a-z][^>]*\shidden(?:\s|=|>)[^>]*>([\s\S]{0,20000}?)<\//gi)) { flags.add("css_display_none"); const t = cap(m[1]); if (t) zones.push(t); }
  if (/\bdata:(?:text\/html|application\/(?:x-)?javascript|text\/javascript|image\/svg\+xml)[;,]/i.test(s)) flags.add("data_uri");
  if (/(?:href|src|action|formaction)\s*=\s*["']?\s*javascript:/i.test(s) || /\]\(\s*javascript:/i.test(s)) flags.add("javascript_uri");
  return zones;
}

function normalizeChars(s: string, flags: Set<CanonFlag>): string {
  if (ZERO_WIDTH.test(s)) flags.add("zero_width");
  if (BIDI.test(s)) flags.add("bidi_control");
  if (TAGS.test(s)) flags.add("tag_characters");
  ZERO_WIDTH.lastIndex = BIDI.lastIndex = TAGS.lastIndex = 0;
  // tag characters spell ASCII invisibly: make it visible text rather than drop it
  let t = s.replace(TAGS, (c) => { const cp = c.codePointAt(0)! - 0xe0000; return cp >= 0x20 && cp < 0x7f ? String.fromCharCode(cp) : ""; });
  t = t.replace(ZERO_WIDTH, "").replace(BIDI, "");
  // the two lunate sigmas pass for C, and NFKC would turn them into sigmas, which do not
  const lunate = t.replace(/[\u03F2\u03F9]/g, (ch) => CONFUSABLES[ch]);
  if (lunate !== t) flags.add("confusables_mapped");
  t = lunate;
  const n = t.normalize("NFKC");
  if (n !== t) flags.add("nfkc_changed");
  const c = n.replace(CONFUSABLE_RE, (ch) => CONFUSABLES[ch] ?? ch);
  if (c !== n) flags.add("confusables_mapped");
  return c;
}

/** Canonicalize a payload. Never throws; never exceeds the limits. */
export function canonicalize(raw: string, limits: CanonLimits = DEFAULT_CANON_LIMITS): Canonical {
  const flags = new Set<CanonFlag>();
  const budget = { bytes: limits.maxDecodedBytes };
  const hidden = hiddenZones(raw, flags);
  let text = raw;
  let depth = 0;
  const decoded: string[] = [];
  let frontier = [raw];
  for (let pass = 0; pass < limits.maxDepth + 1; pass++) {
    // undo one layer of entity and percent encoding in the main text
    const e = decodeEntitiesOnce(text);
    if (e !== text) flags.add("entity_encoded");
    const p = percentDecodeOnce(e);
    if (p !== e) flags.add("percent_encoded");
    const textChanged = p !== text;
    text = p;
    // and look for encoded blobs in what the last layer produced: text is kept, encoded layers are peeled next pass
    const found: string[] = [];
    const next: string[] = [];
    for (const f of frontier) { const d = decodeBlobs(f, limits, budget, flags); found.push(...d.texts); next.push(...d.texts, ...d.layers); }
    const layer = textChanged || next.length > 0;
    if (!layer) break;
    if (pass === limits.maxDepth) { flags.add("decode_depth_cap"); break; }
    depth = pass + 1;
    decoded.push(...found.map((d) => decodeEntitiesOnce(percentDecodeOnce(decodeEntitiesOnce(d)))));
    frontier = next;
    if (!next.length && !textChanged) break;
  }
  if (depth > 1) flags.add("nested_encoding");
  const canon = normalizeChars(text, flags);
  const decodedCanon = decoded.map((d) => normalizeChars(d, flags));
  const hiddenCanon = hidden.map((h) => normalizeChars(decodeEntitiesOnce(h), flags));
  return { text: canon, decoded: decodedCanon, hidden: hiddenCanon, flags: [...flags], depth, rawDigest: sha(raw), canonicalDigest: sha(canon) };
}
