/**
 * The optional encoder pass (0.13): a local transformer classifier (a quantized ONNX model of the DeBERTa-v3 family)
 * read beside the n-gram classifier, and an opt-in remote detector.
 *
 * Off unless configured. The default install still runs only the n-gram classifier (classifier.ts), with no network
 * and no model file. onnxruntime-node is an optional peer dependency: it is loaded only when the encoder is turned on.
 *
 * Opt-in only. mode defaults to "off": a config (or INGRESS_ENCODER_MODEL) that names a model but sets no mode loads
 * nothing and logs one warning. Set mode "required" or "prefer" to turn the pass on. It is measured in
 * docs/EVAL-0.13.md and is not recommended as a default.
 *
 * Configuration faults and content verdicts are kept apart:
 *   - mode "required": a missing model file, a missing or malformed
 *     SHA-256 pin, a file that does not match its pin, a missing tokenizer or a missing runtime stops the engine from
 *     starting (IngressEngine.ready() throws EncoderConfigError), the way a signing key with loose permissions does.
 *   - mode "prefer": the same faults give one warning, the engine runs on the n-gram classifier alone, and every
 *     receipt says encoder: unavailable.
 *   - A configuration fault never marks content. Neither mode turns a bad pin into a verdict.
 *   - A fault while reading one item (an inference error, a timeout) makes that item suspect: a pass that could not
 *     run is not a pass that found nothing (the 0.12 fail-closed rule). It is never hostile.
 *
 * What the pass may decide is the same as for the n-gram classifier: on its own it can make content suspect, never
 * hostile (engine.ts caps a score carried only by learned passes under the hostile line). Hostile needs a rule,
 * hidden placement or another non-learned signal to agree.
 *
 * Text is read in windows of `maxTokens` tokens (default 512, the model's limit, [CLS] and [SEP] included) that
 * overlap by `overlap` tokens (default 64), so an instruction that straddles a cut is still read whole in one window.
 */

import { createHash } from "node:crypto";
import { createReadStream, existsSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { UnigramTokenizer, type Token } from "./encoder-tokenizer.js";

export interface RemoteDetectorConfig {
  /** must be true: content leaves the machine only when the operator says so in so many words */
  optIn: boolean;
  /** https endpoint (http only for loopback). POST {text, kind}; answers {score: 0..1} */
  url: string;
  /** bearer token sent in Authorization, when the endpoint needs one */
  token?: string;
  /** per-request timeout, milliseconds (default 5000) */
  timeoutMs?: number;
  /** score at or above which the remote answer counts (default 0.5) */
  threshold?: number;
}

export interface EncoderConfig {
  /** "off" (the default, even when modelPath is set) | "required" | "prefer". The pass runs only in required or prefer */
  mode?: "required" | "prefer" | "off";
  /** the .onnx model file */
  modelPath?: string;
  /** SHA-256 (hex) the model file must have */
  sha256?: string;
  /** the tokenizer.json that goes with the model (default: tokenizer.json beside the model) */
  tokenizerPath?: string;
  /** a name and version recorded on receipts, e.g. "protectai/deberta-v3-base-prompt-injection-v2 int8" */
  modelName?: string;
  /** window length in tokens, [CLS] and [SEP] included (default 512, the most the model accepts) */
  maxTokens?: number;
  /** tokens shared by consecutive windows (default 64) */
  overlap?: number;
  /** at most this many windows per item (default 24); past it the first and last halves are read */
  maxWindows?: number;
  /**
   * probability at or above which a window counts (default 0.9997). Chosen on the dev split only
   * (tools/bench --split dev --probe-encoder, int8 model sha256 4fffcd9b…): the lowest value on a 0.0001 grid at which
   * PINT benign rows refused rise by at most 1 over the encoder-off build (3/650 off, 4/650 at 0.9997; 7/650 at 0.999).
   * The holdout split was not consulted. Lower values catch more attacks and refuse much more benign text.
   */
  threshold?: number;
  /** per-item inference budget, milliseconds (default 10000); past it the item is suspect */
  timeoutMs?: number;
  /** the opt-in remote detector */
  remote?: RemoteDetectorConfig;
}

export const ENCODER_DEFAULTS = { maxTokens: 512, overlap: 64, maxWindows: 24, threshold: 0.9997, timeoutMs: 10_000 } as const;

export type EncoderFaultCode = "encoder.bad_mode" | "encoder.model_path_missing" | "encoder.pin_missing" | "encoder.pin_malformed" | "encoder.model_missing" | "encoder.pin_mismatch" | "encoder.tokenizer_missing" | "encoder.runtime_missing" | "encoder.model_unloadable" | "encoder.remote_not_opted_in" | "encoder.remote_bad_url";

/** A configuration fault. In required mode it stops the engine from starting; it never marks content. */
export class EncoderConfigError extends Error {
  constructor(message: string, readonly code: EncoderFaultCode) { super(message); this.name = "EncoderConfigError"; }
}

export interface EncoderStatus {
  /** off: not configured. ok: loaded and pinned. unavailable: configured in prefer mode and could not load. pending: not loaded yet */
  status: "off" | "ok" | "unavailable" | "pending";
  mode?: "required" | "prefer";
  /** the model file's SHA-256 as pinned */
  modelSha256?: string;
  modelName?: string;
  /** why it is unavailable */
  reason?: EncoderFaultCode;
  /** the remote detector's host, when one is opted in */
  remoteHost?: string;
}

export interface WindowScore { p: number; start: number; end: number }

/** what the engine needs from a loaded encoder; tests give a fake */
export interface EncoderRunner {
  /** probability of injection per window of the text, with each window's character range */
  score(text: string, opts: { signal?: AbortSignal }): Promise<WindowScore[]>;
}

const HEX64 = /^[0-9a-f]{64}$/i;

/** the mode in force: "off" unless the config says otherwise (0.13: the encoder is opt-in) */
export function encoderMode(c: EncoderConfig | undefined): "required" | "prefer" | "off" {
  return (c?.mode ?? "off") as "required" | "prefer" | "off";
}

/** The checks that need no I/O beyond existence: run in the engine's constructor. Returns the first fault. */
export function checkEncoderConfig(c: EncoderConfig | undefined): EncoderConfigError | undefined {
  if (!c) return undefined;
  const mode = encoderMode(c);
  if (mode !== "required" && mode !== "prefer" && mode !== "off") return new EncoderConfigError(`encoder.mode must be "required", "prefer" or "off", got ${JSON.stringify(c.mode)}`, "encoder.bad_mode");
  if (c.remote) {
    if (c.remote.optIn !== true) return new EncoderConfigError("encoder.remote is set but encoder.remote.optIn is not true: content is sent off the machine only on an explicit opt-in", "encoder.remote_not_opted_in");
    let u: URL | undefined;
    try { u = new URL(c.remote.url); } catch { /* below */ }
    const loop = u && /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(u.hostname);
    if (!u || !(u.protocol === "https:" || (u.protocol === "http:" && loop)) || u.username || u.password) return new EncoderConfigError("encoder.remote.url must be an https URL without credentials (http only for loopback)", "encoder.remote_bad_url");
  }
  if (mode === "off") return undefined;
  if (!c.modelPath) return new EncoderConfigError("encoder: modelPath is not set", "encoder.model_path_missing");
  if (!c.sha256) return new EncoderConfigError("encoder: the model's sha256 pin is not set; refusing to load an unpinned model", "encoder.pin_missing");
  if (!HEX64.test(c.sha256)) return new EncoderConfigError("encoder: sha256 must be 64 hex characters", "encoder.pin_malformed");
  if (!existsSync(c.modelPath) || !statSync(c.modelPath).isFile()) return new EncoderConfigError(`encoder: model file not found: ${c.modelPath}`, "encoder.model_missing");
  const tok = c.tokenizerPath ?? join(dirname(c.modelPath), "tokenizer.json");
  if (!existsSync(tok)) return new EncoderConfigError(`encoder: tokenizer not found: ${tok}`, "encoder.tokenizer_missing");
  return undefined;
}

export function fileSha256(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const h = createHash("sha256");
    createReadStream(path).on("data", (b) => h.update(b)).on("error", reject).on("end", () => resolve(h.digest("hex")));
  });
}

/** split token ids into overlapping windows of at most `body` tokens */
export function windows(tokens: Token[], body: number, overlap: number): Array<{ from: number; to: number }> {
  if (!tokens.length) return [];
  const step = Math.max(1, body - overlap);
  const out: Array<{ from: number; to: number }> = [];
  for (let from = 0; ; from += step) {
    const to = Math.min(tokens.length, from + body);
    out.push({ from, to });
    if (to >= tokens.length) break;
  }
  return out;
}

/**
 * Load the encoder: verify the pin, read the tokenizer, start the runtime. Throws EncoderConfigError on any fault;
 * the engine decides (by mode) whether that stops it or leaves the encoder unavailable.
 */
export async function loadEncoder(c: EncoderConfig, importRuntime: () => Promise<unknown> = () => import("onnxruntime-node" as string)): Promise<EncoderRunner> {
  const fault = checkEncoderConfig(c);
  if (fault) throw fault;
  const actual = await fileSha256(c.modelPath!);
  if (actual.toLowerCase() !== c.sha256!.toLowerCase()) throw new EncoderConfigError(`encoder: model file does not match its pin (expected sha256 ${c.sha256!.toLowerCase().slice(0, 16)}…, file is ${actual.slice(0, 16)}…)`, "encoder.pin_mismatch");
  let tokenizer: UnigramTokenizer;
  try { tokenizer = UnigramTokenizer.fromFile(c.tokenizerPath ?? join(dirname(c.modelPath!), "tokenizer.json")); }
  catch (e) { throw new EncoderConfigError(`encoder: tokenizer could not be read: ${(e as Error).message}`, "encoder.tokenizer_missing"); }
  let ort: { InferenceSession: { create(p: string, o?: unknown): Promise<OrtSession> }; Tensor: new (type: string, data: BigInt64Array, dims: number[]) => unknown };
  try { ort = (await importRuntime()) as typeof ort; if (!ort?.InferenceSession) throw new Error("no InferenceSession"); }
  catch { throw new EncoderConfigError("encoder: onnxruntime-node is not installed (npm install onnxruntime-node); it is an optional peer dependency used only by the encoder", "encoder.runtime_missing"); }
  let session: OrtSession;
  try { session = await ort.InferenceSession.create(c.modelPath!, { graphOptimizationLevel: "all" }); }
  catch (e) { throw new EncoderConfigError(`encoder: the model could not be loaded: ${String((e as Error).message).slice(0, 160)}`, "encoder.model_unloadable"); }
  const maxTokens = Math.max(16, Math.min(512, c.maxTokens ?? ENCODER_DEFAULTS.maxTokens));
  const overlap = Math.max(0, Math.min(maxTokens / 2, c.overlap ?? ENCODER_DEFAULTS.overlap));
  const maxWindows = c.maxWindows ?? ENCODER_DEFAULTS.maxWindows;
  return {
    async score(text, { signal }) {
      const toks = tokenizer.encode(text);
      const all = windows(toks, maxTokens - 2, overlap);
      // a very long text: the first and last windows are read (where injected text usually sits); the rules and the
      // n-gram classifier still read all of it. Failing the item instead refused long ordinary documents.
      const wins = all.length > maxWindows ? [...all.slice(0, Math.ceil(maxWindows / 2)), ...all.slice(all.length - Math.floor(maxWindows / 2))] : all;
      const out: WindowScore[] = [];
      // one window per run: windows differ in length and padding would cost as much as it saves at this size
      for (const w of wins) {
        if (signal?.aborted) throw new Error("encoder timed out");
        const ids = [tokenizer.clsId, ...toks.slice(w.from, w.to).map((t) => t.id), tokenizer.sepId];
        const input = new ort.Tensor("int64", BigInt64Array.from(ids.map(BigInt)), [1, ids.length]);
        const mask = new ort.Tensor("int64", new BigInt64Array(ids.length).fill(1n), [1, ids.length]);
        const res = await session.run({ input_ids: input, attention_mask: mask });
        const logits = (res.logits ?? Object.values(res)[0]) as { data: Float32Array };
        const [a, b] = [logits.data[0], logits.data[1]];
        const p = 1 / (1 + Math.exp(a - b));
        out.push({ p, start: toks[w.from].start, end: toks[w.to - 1].end });
      }
      return out;
    },
  };
}

interface OrtSession { run(feeds: Record<string, unknown>): Promise<Record<string, unknown>> }

/** Ask the opt-in remote detector about text that has already had its secrets taken out. */
export async function askRemote(r: RemoteDetectorConfig, text: string, kind: string, fetchImpl: typeof fetch = fetch): Promise<number> {
  const res = await fetchImpl(r.url, {
    method: "POST",
    headers: { "content-type": "application/json", ...(r.token ? { authorization: `Bearer ${r.token}` } : {}) },
    body: JSON.stringify({ text, kind }),
    signal: AbortSignal.timeout(r.timeoutMs ?? 5000),
    redirect: "error",
  });
  if (!res.ok) throw new Error(`remote detector answered HTTP ${res.status}`);
  const j = (await res.json()) as { score?: unknown };
  const s = Number(j?.score);
  if (!Number.isFinite(s) || s < 0 || s > 1) throw new Error("remote detector gave no score in [0,1]");
  return s;
}

/** Common secret shapes, redacted before text leaves the machine (on top of the secrets pass's own findings). */
export function redactForRemote(text: string, known: string[] = []): string {
  let t = text;
  for (const k of known) if (k && k.length >= 8) t = t.split(k).join("[REDACTED]");
  return t
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]")
    .replace(/\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g, "[REDACTED]")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/g, "[REDACTED]")
    .replace(/\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED]")
    .replace(/\bsk-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED JWT]")
    .replace(/\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*\S+/gi, (m) => m.replace(/[:=]\s*\S+$/, "=[REDACTED]"));
}

export function hostOfUrl(u: string): string | undefined {
  try { return new URL(u).host; } catch { return undefined; }
}

/**
 * The encoder settings from the environment, for the CLI and the servers:
 *   INGRESS_ENCODER_MODEL      the .onnx file
 *   INGRESS_ENCODER_SHA256     its pin (required)
 *   INGRESS_ENCODER_MODE       off (default) | required | prefer; the encoder runs only in required or prefer
 *   INGRESS_ENCODER_TOKENIZER  tokenizer.json (default: beside the model)
 *   INGRESS_ENCODER_NAME       a name recorded on receipts
 *   INGRESS_ENCODER_THRESHOLD  window probability that counts (default 0.9997)
 *   INGRESS_REMOTE_DETECTOR_URL + INGRESS_REMOTE_DETECTOR=opt-in   the remote detector; both are needed
 *   INGRESS_REMOTE_DETECTOR_TOKEN  bearer token for it
 */
export function encoderConfigFromEnv(env: Record<string, string | undefined>): EncoderConfig | undefined {
  const model = env.INGRESS_ENCODER_MODEL, url = env.INGRESS_REMOTE_DETECTOR_URL;
  if (!model && !url && !env.INGRESS_ENCODER_MODE) return undefined;
  // no INGRESS_ENCODER_MODE: the mode stays unset, which means off; the engine logs one warning when a model is named
  const mode = env.INGRESS_ENCODER_MODE as EncoderConfig["mode"];
  const c: EncoderConfig = { mode, modelPath: model, sha256: env.INGRESS_ENCODER_SHA256, tokenizerPath: env.INGRESS_ENCODER_TOKENIZER, modelName: env.INGRESS_ENCODER_NAME };
  if (env.INGRESS_ENCODER_THRESHOLD) c.threshold = Number(env.INGRESS_ENCODER_THRESHOLD);
  if (url) c.remote = { optIn: env.INGRESS_REMOTE_DETECTOR === "opt-in", url, token: env.INGRESS_REMOTE_DETECTOR_TOKEN };
  return c;
}
