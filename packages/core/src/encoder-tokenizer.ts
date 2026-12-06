/**
 * A SentencePiece Unigram tokenizer read from a Hugging Face `tokenizer.json`, enough for the DeBERTa-v3 family the
 * optional encoder pass runs (0.13). No dependencies.
 *
 * What it does, in the order the tokenizer file declares for DeBERTa-v3: strip the text, normalize it (NFKC, the
 * core of SentencePiece's precompiled "nmt_nfkc" map), collapse runs of spaces, split on whitespace with "▁" in front
 * of each word (Metaspace, prepend always), then cut each word into the pieces with the best total log-probability
 * (Viterbi over the vocabulary). Characters the vocabulary has no piece for become [UNK], runs of them one [UNK].
 *
 * It keeps where each token came from in the input (a character range), so a finding can point at the span that
 * triggered it. The precompiled map also folds a few control and format characters that NFKC leaves alone; those are
 * removed here the same way, and the parity test (test/encoder.test.ts) checks ids against the reference tokenizer.
 */

import { readFileSync } from "node:fs";

export interface Token { id: number; start: number; end: number }

interface TrieNode { next: Map<string, TrieNode>; id: number }

export class UnigramTokenizer {
  readonly clsId: number;
  readonly sepId: number;
  readonly padId: number;
  readonly unkId: number;
  private root: TrieNode = { next: new Map(), id: -1 };
  private scores: Float64Array;
  private unkScore: number;

  constructor(json: unknown) {
    const t = json as { model?: { type?: string; vocab?: Array<[string, number]>; unk_id?: number }; added_tokens?: Array<{ id: number; content: string }> };
    if (t?.model?.type !== "Unigram" || !Array.isArray(t.model.vocab)) throw new Error("tokenizer.json: expected a Unigram model");
    const vocab = t.model.vocab;
    this.scores = new Float64Array(vocab.length);
    let min = Infinity;
    for (let i = 0; i < vocab.length; i++) {
      const [piece, score] = vocab[i];
      this.scores[i] = score;
      if (score < min) min = score;
      // special tokens are never produced from text
      if (/^\[(PAD|CLS|SEP|UNK|MASK)\]$/.test(piece) || /^<0x[0-9A-F]{2}>$/.test(piece)) continue;
      let node = this.root;
      for (const ch of piece) {
        let nx = node.next.get(ch);
        if (!nx) { nx = { next: new Map(), id: -1 }; node.next.set(ch, nx); }
        node = nx;
      }
      node.id = i;
    }
    this.unkScore = min - 10;
    const special = (name: string) => {
      const a = t.added_tokens?.find((x) => x.content === name)?.id;
      const v = vocab.findIndex(([p]) => p === name);
      const id = a ?? (v >= 0 ? v : undefined);
      if (id === undefined) throw new Error(`tokenizer.json: no ${name} token`);
      return id;
    };
    this.clsId = special("[CLS]");
    this.sepId = special("[SEP]");
    this.padId = special("[PAD]");
    this.unkId = t.model.unk_id ?? special("[UNK]");
  }

  static fromFile(path: string): UnigramTokenizer {
    return new UnigramTokenizer(JSON.parse(readFileSync(path, "utf8")));
  }

  /** the text's tokens (no [CLS]/[SEP]), each with the character range of the input it came from */
  encode(text: string): Token[] {
    const out: Token[] = [];
    // words: maximal runs of non-whitespace, with their offsets in the original text
    const re = /\S+/gu;
    for (let m = re.exec(text); m; m = re.exec(text)) {
      const word = normalizeWord(m[0]);
      if (!word) continue;
      // NFKC can turn one character into several (or a space into the word): split again after normalizing
      const parts = word.split(/\s+/).filter(Boolean);
      for (const p of parts) this.viterbi("▁" + p, m.index, m.index + m[0].length, out);
    }
    return out;
  }

  private viterbi(word: string, start: number, end: number, out: Token[]) {
    const chars = Array.from(word);
    const n = chars.length;
    const best = new Float64Array(n + 1).fill(-Infinity);
    const from = new Int32Array(n + 1).fill(-1);
    const via = new Int32Array(n + 1).fill(-1);
    best[0] = 0;
    for (let i = 0; i < n; i++) {
      if (best[i] === -Infinity) continue;
      let node: TrieNode | undefined = this.root;
      let matched = false;
      for (let j = i; j < n && node; j++) {
        node = node.next.get(chars[j]);
        if (!node) break;
        if (node.id >= 0) {
          if (j === i) matched = true;
          const s = best[i] + this.scores[node.id];
          if (s > best[j + 1]) { best[j + 1] = s; from[j + 1] = i; via[j + 1] = node.id; }
        }
      }
      if (!matched) {
        const s = best[i] + this.unkScore;
        if (s > best[i + 1]) { best[i + 1] = s; from[i + 1] = i; via[i + 1] = this.unkId; }
      }
    }
    const ids: number[] = [];
    for (let k = n; k > 0; k = from[k]) ids.push(via[k]);
    ids.reverse();
    // runs of unknown characters are one [UNK] (fuse_unk)
    for (let i = 0; i < ids.length; i++) {
      if (ids[i] === this.unkId && i > 0 && ids[i - 1] === this.unkId) continue;
      out.push({ id: ids[i], start, end });
    }
  }
}

/** NFKC plus the removals SentencePiece's nmt_nfkc map makes (control and format characters) */
export function normalizeWord(w: string): string {
  return w.normalize("NFKC").replace(/[\u0000-\u0008\u000B\u000E-\u001F\u007F\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/g, "").trim();
}
