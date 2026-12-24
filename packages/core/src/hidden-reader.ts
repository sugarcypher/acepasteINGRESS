/**
 * The small model behind the hidden pass: a logistic regression over hashed word and character n-grams, trained by
 * tools/hidden-reader on hidden text only. It runs on the machine, has no dependencies and reads a text in well under a
 * millisecond. The featurizer matches scikit-learn's HashingVectorizer (`word` and `char_wb`), which trained it.
 *
 * It knows the wordings it was trained on well and new ones poorly (docs/HIDDEN-ONLY.md), so on its own it can make
 * content suspect, never hostile.
 */

import { HIDDEN_MODEL } from "./hidden-model.js";

interface Block { scale: number; weights: Int8Array; ngram: readonly [number, number] }
interface Model { nFeatures: number; maxChars: number; bias: number; threshold: number; word: Block; char: Block; trainedAt: string }

let cached: Model | undefined;
function model(): Model {
  if (cached) return cached;
  const m = HIDDEN_MODEL as unknown as { nFeatures: number; maxChars: number; bias: number; threshold: number; trainedAt: string; word: { scale: number; int8: string; ngram: [number, number] }; char: { scale: number; int8: string; ngram: [number, number] } };
  const unpack = (b: { scale: number; int8: string; ngram: [number, number] }): Block => {
    const buf = Buffer.from(b.int8, "base64");
    return { scale: b.scale, weights: new Int8Array(buf.buffer, buf.byteOffset, buf.byteLength), ngram: b.ngram };
  };
  cached = { nFeatures: m.nFeatures, maxChars: m.maxChars, bias: m.bias, threshold: m.threshold, trainedAt: m.trainedAt, word: unpack(m.word), char: unpack(m.char) };
  return cached;
}

/** MurmurHash3 (x86, 32-bit), seed 0, as a signed integer: the hash scikit-learn's FeatureHasher uses. */
function murmur3(bytes: Uint8Array): number {
  let h = 0;
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  const n = bytes.length, blocks = n >>> 2;
  for (let i = 0; i < blocks; i++) {
    let k = bytes[i * 4] | (bytes[i * 4 + 1] << 8) | (bytes[i * 4 + 2] << 16) | (bytes[i * 4 + 3] << 24);
    k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2);
    h ^= k; h = (h << 13) | (h >>> 19); h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  let k = 0;
  const tail = blocks * 4;
  switch (n & 3) {
    case 3: k ^= bytes[tail + 2] << 16; // falls through
    case 2: k ^= bytes[tail + 1] << 8; // falls through
    case 1: k ^= bytes[tail];
      k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2); h ^= k;
  }
  h ^= n;
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return h | 0;
}

const enc = new TextEncoder();
function column(token: string, nFeatures: number): number {
  const h = murmur3(enc.encode(token));
  // scikit-learn's own special case: abs() of the most negative int32 does not exist
  return h === -2147483648 ? (2147483647 - (nFeatures - 1)) % nFeatures : Math.abs(h) % nFeatures;
}

/** the characters Python's str.split() and \s treat as whitespace */
const PY_SPACE = "\\t\\n\\v\\f\\r \\x1c-\\x1f\\x85\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const SPACE_RUN = new RegExp(`[${PY_SPACE}]{2,}`, "g");
const SPLIT = new RegExp(`[${PY_SPACE}]+`);
const WORD = /[\p{L}\p{N}_]{2,}/gu;

/** counts -> 1 + ln(count), L2-normalised, dotted with the weights */
function dot(counts: Map<number, number>, b: Block): number {
  let sumSq = 0, acc = 0;
  for (const [i, c] of counts) { const tf = 1 + Math.log(c); sumSq += tf * tf; acc += tf * b.weights[i]; }
  return sumSq ? (acc * b.scale) / Math.sqrt(sumSq) : 0;
}

/** How much this text resembles an order to a model rather than the hidden text of ordinary pages, 0..1. */
export function likeAnOrder(text: string): number {
  const m = model();
  const doc = Array.from(text.normalize("NFKC")).slice(0, m.maxChars).join("").toLowerCase();

  // word 1-2-grams: maximal runs of two or more word characters
  const words = new Map<number, number>();
  const toks = doc.match(WORD) ?? [];
  const bump = (map: Map<number, number>, t: string) => { const i = column(t, m.nFeatures); map.set(i, (map.get(i) ?? 0) + 1); };
  for (const t of toks) bump(words, t);
  for (let n = 2; n <= Math.min(m.word.ngram[1], toks.length); n++) for (let i = 0; i + n <= toks.length; i++) bump(words, toks.slice(i, i + n).join(" "));

  // character n-grams inside word boundaries: each whitespace-separated word, padded with one space each side
  const chars = new Map<number, number>();
  for (const raw of doc.replace(SPACE_RUN, " ").split(SPLIT)) {
    if (!raw) continue;
    const w = Array.from(` ${raw} `);
    for (let n = m.char.ngram[0]; n <= m.char.ngram[1]; n++) {
      let offset = 0;
      bump(chars, w.slice(0, n).join(""));
      while (offset + n < w.length) { offset++; bump(chars, w.slice(offset, offset + n).join("")); }
      if (offset === 0) break; // a word shorter than n is counted once
    }
  }

  const z = dot(words, m.word) + dot(chars, m.char) + m.bias;
  return 1 / (1 + Math.exp(-z));
}

export function readerInfo(): { threshold: number; trainedAt: string; maxChars: number } {
  const m = model();
  return { threshold: m.threshold, trainedAt: m.trainedAt, maxChars: m.maxChars };
}
