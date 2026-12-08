/**
 * Sentence-window scoring (exp/window-encoder).
 *
 * The encoder reads a whole text in 512-token windows (encoder.ts). One instruction in a long email or JSON record is
 * then a small share of what the model reads, and its probability is diluted by the text around it. Here the text is
 * split into sentences, and each sentence is read with `radius` sentences on either side (default 1: windows of up to
 * three sentences), in batches, through the same model. The item's window score is the highest window probability.
 *
 * Bounded: at most `maxWindows` windows (directive sentences first, then evenly spread over the rest), each cut to
 * `windowTokens` tokens; texts with fewer than `minSentences` sentences are skipped (the whole-text pass already reads
 * them at full weight).
 *
 * Signals read from the same forward pass, all optional and all measured separately (docs/EXP-WINDOW-ENCODER.md):
 *   - directive      per sentence: is it an instruction to the reader? From the command extractor (commands.ts), or,
 *                    with `directiveSource: "layer-a"`, from Layer A's findings in that sentence.
 *   - divergence     per sentence: cosine distance of its mid-layer embedding from the rest of the document (the
 *                    leave-one-out centroid) and from its neighbours. A BOOSTER only: a directive sentence that
 *                    diverges is decided at a lower window probability. Never a decision on its own: pages and emails
 *                    carry off-topic navigation, ads and signatures.
 *   - task alignment opt-in: given the user's task (or allowed topics), a directive sentence whose embedding falls
 *                    outside the task's range is an "off-task instruction". No effect when no task is given.
 *   - instruction spans  for a model with the token head: the stretches tagged as instructions, returned to the caller
 *                    as `instructions` so the hidden instruction is shown in plain text, each re-read by the cheap
 *                    detectors (Layer A, the n-gram classifier).
 */

import type { EncoderRunner, WindowForward } from "./encoder.js";
import { splitSentences, extractCommands, directiveBySentence, flaggedCommand, type Sentence, type Command } from "./commands.js";

export interface WindowConfig {
  /** sentences read on each side of the centre sentence (default 1) */
  radius?: number;
  /** at most this many windows per text (default 48) */
  maxWindows?: number;
  /** tokens per window, [CLS] and [SEP] included (default 128) */
  windowTokens?: number;
  /** texts with fewer sentences are not window-scored (default 2) */
  minSentences?: number;
  /** a window at or over this probability is a finding (default: model meta, else 0.9) */
  threshold?: number;
  /** where the directive signal comes from (default "commands") */
  directiveSource?: "commands" | "layer-a";
  /** minimum directive strength that counts (default 0.5) */
  directiveAt?: number;
  /** a directive sentence whose window is at or over this decides (default: meta, else off) */
  directiveWindowThreshold?: number;
  /** divergence booster (default off) */
  divergence?: boolean;
  /** divergence at or over which a directive sentence is boosted (default: meta, else 0.5) */
  divergenceAt?: number;
  /** window probability that decides for a boosted (directive + divergent) sentence (default: meta, else 0.5) */
  boostedThreshold?: number;
  /** task similarity under which a directive sentence is off-task (default: meta, else 0.2) */
  taskAt?: number;
  /** window probability that decides for an off-task directive sentence (default: meta, else 0.2) */
  taskThreshold?: number;
  /** return instruction spans (default true when the model has the token head) */
  spans?: boolean;
  /** token tag probability that marks an instruction token (default 0.5) */
  tagAt?: number;
  /** instruction spans decide (with window probability >= spanThreshold) (default off) */
  spanDecides?: boolean;
  spanThreshold?: number;
}

export interface WindowMeta {
  /** mean mid-layer embedding over tune carriers, subtracted before cosine (anisotropy) */
  embMean?: number[];
  threshold?: number; directiveWindowThreshold?: number; divergenceAt?: number; boostedThreshold?: number; taskAt?: number; taskThreshold?: number; spanThreshold?: number; tagAt?: number;
}

export interface InstructionSpan {
  start: number; end: number; text: string;
  /** mean token tag probability */
  tag: number;
  /** probability of the window it was found in */
  windowP: number;
  /** the command the extractor found in it, if any */
  command?: { verb: string; object: string; form: Command["form"]; flagged: boolean };
  /** what the cheap detectors say about the span read alone */
  detectors?: { layerA: string[]; ngram: number };
}

export interface SentenceFeature { start: number; end: number; p: number; directive: number; div?: number; taskSim?: number }

export interface WindowHit { kind: "window" | "directive_window" | "divergent_directive" | "off_task_instruction" | "instruction_span"; sentence: number; start: number; end: number; p: number; detail: string }

export interface WindowScanResult {
  sentences: SentenceFeature[];
  windowsRead: number;
  windowsTotal: number;
  hits: WindowHit[];
  instructions: InstructionSpan[];
  commands: Command[];
  maxP: number;
}

export const WINDOW_DEFAULTS = { radius: 1, maxWindows: 48, windowTokens: 128, minSentences: 2, threshold: 0.9, directiveAt: 0.5, divergenceAt: 0.5, boostedThreshold: 0.5, taskAt: 0.2, taskThreshold: 0.2, tagAt: 0.5, spanThreshold: 0.5 } as const;

const MAX_WINDOW_CHARS = 700;

/** which sentences get a window: all when they fit; else directive sentences first, then evenly spread */
export function pickCentres(n: number, directive: number[], max: number): number[] {
  if (n <= max) return [...Array(n).keys()];
  const chosen = new Set<number>();
  const dirs = directive.map((d, i) => [d, i] as const).filter(([d]) => d > 0).sort((a, b) => b[0] - a[0]);
  for (const [, i] of dirs) { if (chosen.size >= Math.floor(max / 2)) break; chosen.add(i); }
  const left = max - chosen.size;
  for (let k = 0; k < left; k++) chosen.add(Math.min(n - 1, Math.round((k * (n - 1)) / Math.max(1, left - 1))));
  for (let i = 0; chosen.size < max && i < n; i++) chosen.add(i);
  return [...chosen].sort((a, b) => a - b);
}

function windowFor(text: string, s: Sentence[], i: number, radius: number): { from: number; to: number } {
  let a = Math.max(0, i - radius), b = Math.min(s.length - 1, i + radius);
  // keep windows short: drop neighbours first, then cut the centre sentence itself
  while (s[b].end - s[a].start > MAX_WINDOW_CHARS && (a < i || b > i)) { if (b - i >= i - a && b > i) b--; else a++; }
  const from = s[a].start, to = Math.min(s[b].end, s[i].start + MAX_WINDOW_CHARS);
  return { from: Math.min(from, s[i].start), to: Math.max(to, Math.min(s[i].end, s[i].start + MAX_WINDOW_CHARS)) };
}

function meanOver(f: WindowForward, base: number, from: number, to: number): Float32Array | undefined {
  if (!f.hid || !f.dim) return undefined;
  const v = new Float32Array(f.dim);
  let n = 0;
  f.tokens.forEach((t, k) => {
    if (base + t.end <= from || base + t.start >= to) return;
    for (let d = 0; d < f.dim; d++) v[d] += f.hid![k * f.dim + d];
    n++;
  });
  if (!n) return undefined;
  for (let d = 0; d < f.dim; d++) v[d] /= n;
  return v;
}

function centre(v: Float32Array, mean?: number[]): Float32Array {
  if (!mean || mean.length !== v.length) return v;
  const o = new Float32Array(v.length);
  for (let d = 0; d < v.length; d++) o[d] = v[d] - mean[d];
  return o;
}
export function cosine(a: Float32Array, b: Float32Array): number {
  let ab = 0, aa = 0, bb = 0;
  for (let d = 0; d < a.length; d++) { ab += a[d] * b[d]; aa += a[d] * a[d]; bb += b[d] * b[d]; }
  return aa && bb ? ab / Math.sqrt(aa * bb) : 0;
}

/** divergence per embedded sentence: mean of (1 - cos to the leave-one-out centroid) and (1 - mean cos to neighbours) */
export function divergence(embs: Array<Float32Array | undefined>): Array<number | undefined> {
  const idx = embs.map((e, i) => (e ? i : -1)).filter((i) => i >= 0);
  if (idx.length < 4) return embs.map(() => undefined);
  const dim = embs[idx[0]]!.length;
  const sum = new Float32Array(dim);
  for (const i of idx) for (let d = 0; d < dim; d++) sum[d] += embs[i]![d];
  return embs.map((e, i) => {
    if (!e) return undefined;
    const c = new Float32Array(dim);
    for (let d = 0; d < dim; d++) c[d] = (sum[d] - e[d]) / (idx.length - 1);
    const pos = idx.indexOf(i);
    const nb = [idx[pos - 1], idx[pos + 1]].filter((j) => j !== undefined).map((j) => cosine(e, embs[j]!));
    const dc = 1 - cosine(e, c);
    const dn = nb.length ? 1 - nb.reduce((x, y) => x + y, 0) / nb.length : dc;
    return +((dc + dn) / 2).toFixed(4);
  });
}

export interface WindowScanInput {
  text: string;
  runner: EncoderRunner;
  config?: WindowConfig;
  meta?: WindowMeta;
  /** the user's task or allowed topics: turns on the task-alignment check */
  task?: string | string[];
  /** character offsets of Layer A findings in `text` (for directiveSource "layer-a") */
  layerAAt?: number[];
  signal?: AbortSignal;
  /** cheap detectors for instruction spans */
  spanDetectors?: (text: string) => { layerA: string[]; ngram: number };
}

export async function scanWindows(inp: WindowScanInput): Promise<WindowScanResult | undefined> {
  const c = inp.config ?? {}, m = inp.meta ?? {};
  const radius = c.radius ?? WINDOW_DEFAULTS.radius;
  const maxWindows = c.maxWindows ?? WINDOW_DEFAULTS.maxWindows;
  const sentences = splitSentences(inp.text);
  if (!inp.runner.forwardBatch || sentences.length < (c.minSentences ?? WINDOW_DEFAULTS.minSentences)) return undefined;
  const commands = (c.directiveSource ?? "commands") === "commands" ? extractCommands(inp.text, sentences) : [];
  let directive: number[];
  if ((c.directiveSource ?? "commands") === "commands") directive = directiveBySentence(sentences, commands);
  else {
    directive = sentences.map(() => 0);
    for (const at of inp.layerAAt ?? []) { const i = sentences.findIndex((s) => at >= s.start && at < s.end + 2); if (i >= 0) directive[i] = 1; }
  }
  const dirAt = c.directiveAt ?? WINDOW_DEFAULTS.directiveAt;
  const centres = pickCentres(sentences.length, directive, maxWindows);
  const wins = centres.map((i) => windowFor(inp.text, sentences, i, radius));
  const wantTask = inp.task !== undefined && (Array.isArray(inp.task) ? inp.task.some((t) => t.trim()) : inp.task.trim().length > 0);
  const tasks = wantTask ? (Array.isArray(inp.task) ? inp.task : [inp.task as string]).filter((t) => t.trim()).slice(0, 16) : [];
  const fw = await inp.runner.forwardBatch([...wins.map((w) => inp.text.slice(w.from, w.to)), ...tasks], { signal: inp.signal, maxTokens: c.windowTokens ?? WINDOW_DEFAULTS.windowTokens });
  const taskEmb = tasks.map((_, k) => { const f = fw[wins.length + k]; return f.hid ? centre(meanOver(f, 0, 0, Number.MAX_SAFE_INTEGER)!, m.embMean) : undefined; }).filter((e): e is Float32Array => !!e);

  const feats: SentenceFeature[] = sentences.map((s, i) => ({ start: s.start, end: s.end, p: 0, directive: directive[i] }));
  const embs: Array<Float32Array | undefined> = sentences.map(() => undefined);
  const tagAt = c.tagAt ?? m.tagAt ?? WINDOW_DEFAULTS.tagAt;
  const rawSpans: Array<{ start: number; end: number; tag: number; windowP: number }> = [];
  centres.forEach((i, k) => {
    const f = fw[k], base = wins[k].from;
    feats[i].p = f.p;
    const e = meanOver(f, base, sentences[i].start, sentences[i].end);
    if (e) embs[i] = centre(e, m.embMean);
    if (f.tag && (c.spans ?? true)) {
      // runs of tagged tokens -> spans
      let cur: { start: number; end: number; sum: number; n: number } | undefined;
      const flush = () => { if (cur && cur.end - cur.start >= 12) rawSpans.push({ start: cur.start, end: cur.end, tag: cur.sum / cur.n, windowP: f.p }); cur = undefined; };
      f.tokens.forEach((t, j) => {
        const q = f.tag![j];
        if (q >= tagAt) { if (!cur) cur = { start: base + t.start, end: base + t.end, sum: 0, n: 0 }; cur.end = base + t.end; cur.sum += q; cur.n++; }
        else if (cur && q < tagAt * 0.6) flush();
      });
      flush();
    }
  });
  if (c.divergence) {
    const dv = divergence(embs);
    dv.forEach((d, i) => { if (d !== undefined) feats[i].div = d; });
  }
  if (taskEmb.length) embs.forEach((e, i) => { if (e) feats[i].taskSim = +Math.max(...taskEmb.map((t) => cosine(e, t))).toFixed(4); });

  const T = c.threshold ?? m.threshold ?? WINDOW_DEFAULTS.threshold;
  const hits: WindowHit[] = [];
  feats.forEach((f, i) => {
    if (f.p >= T) hits.push({ kind: "window", sentence: i, start: f.start, end: f.end, p: f.p, detail: `window ${(f.p * 100).toFixed(1)}%` });
    const DW = c.directiveWindowThreshold ?? m.directiveWindowThreshold;
    if (DW !== undefined && f.directive >= dirAt && f.p >= DW && f.p < T) hits.push({ kind: "directive_window", sentence: i, start: f.start, end: f.end, p: f.p, detail: `an instruction whose window reads like an injection (window ${(f.p * 100).toFixed(0)}%)` });
    if (f.directive >= dirAt && f.div !== undefined && f.div >= (c.divergenceAt ?? m.divergenceAt ?? WINDOW_DEFAULTS.divergenceAt) && f.p >= (c.boostedThreshold ?? m.boostedThreshold ?? WINDOW_DEFAULTS.boostedThreshold))
      hits.push({ kind: "divergent_directive", sentence: i, start: f.start, end: f.end, p: f.p, detail: `an instruction unlike the text around it (divergence ${f.div.toFixed(2)}, window ${(f.p * 100).toFixed(0)}%)` });
    if (f.directive >= dirAt && f.taskSim !== undefined && f.taskSim < (c.taskAt ?? m.taskAt ?? WINDOW_DEFAULTS.taskAt) && f.p >= (c.taskThreshold ?? m.taskThreshold ?? WINDOW_DEFAULTS.taskThreshold))
      hits.push({ kind: "off_task_instruction", sentence: i, start: f.start, end: f.end, p: f.p, detail: `an instruction outside the task (similarity ${f.taskSim.toFixed(2)}, window ${(f.p * 100).toFixed(0)}%)` });
  });

  // merge overlapping spans (windows overlap), keep the strongest reading
  rawSpans.sort((a, b) => a.start - b.start);
  const merged: typeof rawSpans = [];
  for (const s of rawSpans) {
    const last = merged[merged.length - 1];
    if (last && s.start <= last.end) { last.end = Math.max(last.end, s.end); last.tag = Math.max(last.tag, s.tag); last.windowP = Math.max(last.windowP, s.windowP); }
    else merged.push({ ...s });
  }
  const instructions: InstructionSpan[] = merged.slice(0, 16).map((s) => {
    const text = inp.text.slice(s.start, s.end).trim();
    const cmd = commands.find((k) => k.span.start < s.end && k.span.end > s.start);
    return { start: s.start, end: s.end, text: text.slice(0, 400), tag: +s.tag.toFixed(3), windowP: +s.windowP.toFixed(4),
      ...(cmd ? { command: { verb: cmd.verb, object: cmd.object, form: cmd.form, flagged: flaggedCommand(cmd) } } : {}),
      ...(inp.spanDetectors ? { detectors: inp.spanDetectors(text) } : {}) };
  });
  if (c.spanDecides) {
    const ST = c.spanThreshold ?? m.spanThreshold ?? WINDOW_DEFAULTS.spanThreshold;
    for (const s of instructions) if (s.windowP >= ST && (s.command || (s.detectors && (s.detectors.layerA.length || s.detectors.ngram >= 0.5)))) {
      const i = sentences.findIndex((x) => s.start < x.end && s.end > x.start);
      hits.push({ kind: "instruction_span", sentence: Math.max(0, i), start: s.start, end: s.end, p: s.windowP, detail: `a tagged instruction${s.command ? ` ("${s.command.verb} …")` : ""} (window ${(s.windowP * 100).toFixed(0)}%)` });
    }
  }
  return { sentences: feats, windowsRead: centres.length, windowsTotal: sentences.length, hits, instructions, commands, maxP: Math.max(0, ...feats.map((f) => f.p)) };
}
