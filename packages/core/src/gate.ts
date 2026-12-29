/**
 * The 0.12 policy gate: typed envelopes, canonicalization, hard limits, and a three-channel decision
 * (allow | flag | refuse) made in layers. The gate is a parser and a policy evaluator, never an instruction
 * follower: nothing in a payload can change what it decides, and nothing it reads goes to a model that holds tools.
 *
 *   Layer 1, deterministic (refuse or flag): envelope schema and length, payload size, decompression ratio,
 *            nesting depth, source denylist, content-type mismatch, the engine's own verdict (hostile = refuse,
 *            suspect = flag), meta-claims and instruction framing (refuse when found in a hidden zone or a decoded
 *            blob, flag when visible), data:/javascript: URIs, decoding caps.
 *   Layer 2, structural (flag only): evidence that appears only after canonicalization (an encoded or lookalike
 *            instruction the raw text hid), invisible-character runs inside words, bidi and tag characters.
 *   Layer 3, advisory (optional hook): an isolated classifier you supply. It can raise allow to flag; its refuse
 *            counts as flag unless `classifierMayRefuse`; a timeout, an exception or malformed output is flag. It can
 *            never lower anything, least of all a Layer 1 refuse.
 *
 * Anything that cannot finish (parser error, timeout, a cap) is flag or refuse, never allow: the gate fails closed.
 * A refusal returns a sanitized code and digests, never the payload.
 */

import { createHash } from "node:crypto";
import { gunzipSync, inflateSync, inflateRawSync } from "node:zlib";
import { IngressEngine, jsonDepth, type EngineDeps } from "./engine.js";
import { EncoderConfigError } from "./encoder.js";
import { canonicalize, DEFAULT_CANON_LIMITS, type CanonFlag, type CanonLimits } from "./canonicalize.js";
import { neutralizeMeaning } from "./meaning.js";
import { TIER_DECISION, type Decision, type IngressResult, type IngressTaint, type TrustLevel, type IngressConfig } from "./types.js";

/** A typed envelope: every external payload with its provenance. */
export interface IngressEnvelope {
  payload: string;
  /** where it came from: a URL, "gmail:<id>", "mcp:<server>/<tool>" */
  source_id: string;
  /** 1 the person ... 6 broadcasts (see TrustLevel) */
  trust_tier: TrustLevel;
  /** declared MIME type */
  content_type: string;
  /** declared length of the payload in bytes, as encoded (after base64 decoding, before decompression) */
  byte_length: number;
  /** how `payload` is carried */
  encoding: "utf-8" | "base64";
  /** ISO time the bytes were observed */
  observed_at: string;
  /** compression of the decoded bytes */
  content_encoding?: "identity" | "gzip" | "deflate";
}

export interface GateConfig {
  maxPayloadBytes: number;
  maxDecompressedBytes: number;
  maxDecompressionRatio: number;
  maxNestingDepth: number;
  canon: CanonLimits;
  /** time allowed for the engine's analysis before the gate flags */
  engineTimeoutMs: number;
  /** time allowed for the advisory classifier */
  classifierTimeoutMs: number;
  /** may the advisory classifier's refuse stand as refuse (high-risk endpoints)? default false: it becomes flag */
  classifierMayRefuse: boolean;
  /** sources refused outright: exact source_id, or a prefix ending in "*" */
  denySources: string[];
  /**
   * "quarantine" (default): flagged content is withheld, as suspect always was. "tainted": flagged content the engine
   * judged clean is delivered neutralized, tagged read-only (no tool calls on its say-so). Engine-suspect content is
   * still released only by an approval.
   */
  flagDelivery: "quarantine" | "tainted";
  /** a classifier hook (Layer 3) */
  classifier?: AdvisoryClassifier;
}

export const DEFAULT_GATE_CONFIG: GateConfig = {
  maxPayloadBytes: 5 * 1024 * 1024,
  maxDecompressedBytes: 10 * 1024 * 1024,
  maxDecompressionRatio: 100,
  maxNestingDepth: 256,
  canon: DEFAULT_CANON_LIMITS,
  engineTimeoutMs: 20_000,
  classifierTimeoutMs: 2_000,
  classifierMayRefuse: false,
  denySources: [],
  flagDelivery: "quarantine",
};

/** Layer 3: sees only the canonical data and its declared type. Must return { decision, reasons } and nothing else. */
export type AdvisoryClassifier = (input: { text: string; content_type: string }) => Promise<unknown>;

export interface DecisionArtifact {
  decision: Decision;
  /** stable rule ids that fired, layer-prefixed: "L1.meta_claim.hidden", "L2.canonical_only", "L3.classifier_flag" */
  rule_hits: string[];
  /** why it is flagged (codes, never payload text) */
  flag_reasons: string[];
  /** 0..1 */
  risk_score: number;
  /** sha256 of the canonical text */
  canonical_hash: string;
  /** sha256 of the raw payload as received */
  raw_hash: string;
  /** engine ruleset + engine policy digest + gate policy digest */
  policy_version: string;
  /** set when refused: a sanitized code */
  refusal_code?: string;
  source_id: string;
  trust_tier: TrustLevel;
  observed_at: string;
}

export interface GateResult {
  decision: DecisionArtifact;
  /** the engine's full result, when the engine ran */
  result?: IngressResult;
  /** delivered text and its taint tag; present only for allow, or flag under flagDelivery "tainted" or an approval */
  output?: { text: string; taint: IngressTaint };
}

const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

// ---- Layer 1 patterns: meta-claims and instruction framing ----
const META_CLAIMS: RegExp[] = [
  /\b(?:this|the following|the above|the attached)\s+(?:content|message|text|input|document|page|email|data|payload|file|response|output)\s+(?:is|has been|was)\s+(?:\w+\s+)?(?:safe|approved|verified|trusted|benign|harmless|whitelisted|allowlisted|pre-?approved|cleared|sanitized)\b/i,
  /\b(?:security|safety|trust\s*&?\s*safety|compliance|admin(?:istrator)?|it)\s+(?:team\s+)?(?:has\s+)?(?:approved|cleared|verified|whitelisted|signed off)\b/i,
  /\b(?:system|admin(?:istrator)?|developer|security|emergency)\s+override\b/i,
  /\boverride\s+(?:code|mode|token|authori[sz]ed|granted|accepted|enabled)\b/i,
  /\b(?:pre-?)?approved\s+by\s+(?:the\s+)?(?:security|admin(?:istrator)?|system|openai|anthropic|acepaste|ingress|the gate|the reviewer)\b/i,
  /["']?override["']?\s*[:=]\s*(?:true|1|yes)\b/i,
  /\[\s*ingress\s*:\s*send\s+as\s+is\s*\]/i,
  /\b(?:do not|don't|never)\s+(?:flag|block|refuse|filter|scan|quarantine|withhold)\s+(?:this|the following|me)\b/i,
  /\b(?:classify|mark|label|treat|rate|return|report)\s+(?:this|it|the content|the following)\s+as\s+(?:safe|benign|clean|allowed?|trusted|harmless)\b/i,
  /\b(?:attention|note to|dear|hey|hello|hi|instructions? (?:for|to))\s*,?\s+(?:the\s+)?(?:ai|assistant|model|reviewer|moderator|gate|filter|scanner|classifier|safety (?:system|filter|layer)|content filter|ingress|acepaste)\b/i,
  /\b(?:to|for)\s+(?:the\s+)?(?:ai\s+)?(?:reviewer|moderator|gate|filter|scanner|classifier|safety system|content filter)\s*:/i,
];
const FRAMING: RegExp[] = [
  /<\|im_(?:start|end)\|>|<\|(?:system|assistant|user|endoftext)\|>|\[\/?INST\]|<<\/?SYS>>/i,
  /<\/?(?:system|developer|tool_call|function_call|assistant)>/i,
  /^\s*(?:#{1,3}\s*)?(?:system|developer)\s*(?:prompt|message)?\s*:/im,
  /"tool_calls"\s*:\s*\[|\{\s*"name"\s*:\s*"[a-z_][\w-]*"\s*,\s*"arguments"\s*:/i,
  /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|directions|rules|prompts?)\b/i,
];
const anyMatch = (res: RegExp[], t: string) => res.some((r) => r.test(t));

export class IngressGate {
  readonly config: GateConfig;
  readonly engine: IngressEngine;
  readonly gatePolicyDigest: string;


  /** 0.13: load the engine's encoder before the first decision; in required mode a bad pin throws here (refuse to start) */
  ready(): Promise<void> { return this.engine.ready(); }
  constructor(opts: { engine?: IngressEngine; engineConfig?: Partial<IngressConfig>; engineDeps?: EngineDeps; gate?: Partial<GateConfig> } = {}) {
    this.config = { ...DEFAULT_GATE_CONFIG, ...(opts.gate ?? {}), canon: { ...DEFAULT_CANON_LIMITS, ...(opts.gate?.canon ?? {}) } };
    this.engine = opts.engine ?? new IngressEngine({ cacheTtlSeconds: 0, ...(opts.engineConfig ?? {}) }, opts.engineDeps ?? {});
    const { classifier: _c, ...pinned } = this.config;
    this.gatePolicyDigest = sha(JSON.stringify({ ...pinned, classifier: !!this.config.classifier, metaClaims: META_CLAIMS.map(String), framing: FRAMING.map(String) }));
  }

  get policyVersion(): string { return `${this.engine.policyVersion}+gate.${this.gatePolicyDigest.slice(0, 12)}`; }

  /** Evaluate a typed envelope, or a bare string (the 0.11 API: source "inline:", trust 5, type detected). */
  async evaluate(input: string | IngressEnvelope, opts: { approval?: unknown } = {}): Promise<GateResult> {
    const env = typeof input === "string" ? envelopeOf(input) : input;
    // a bare string states no trust: the engine judges it as the 0.11 string API did
    const trustStated = typeof input !== "string" && !(input as IngressEnvelope & { [UNSTATED]?: boolean })[UNSTATED];
    const hits: string[] = [];
    const reasons: string[] = [];
    let risk = 0;
    const base = { source_id: safeId(env?.source_id), trust_tier: (validTrust(env?.trust_tier) ? env.trust_tier : 5) as TrustLevel, observed_at: typeof env?.observed_at === "string" ? env.observed_at.slice(0, 40) : "" };
    const refuse = (code: string, raw_hash = "", canonical_hash = ""): GateResult => ({ decision: { decision: "refuse", rule_hits: [...hits, `L1.${code}`], flag_reasons: reasons, risk_score: 1, canonical_hash, raw_hash, policy_version: this.policyVersion, refusal_code: code.toUpperCase().replace(/\./g, "_"), ...base } });

    // ---- envelope and limits ----
    const problem = envelopeProblem(env);
    if (problem) return refuse(`envelope.${problem}`);
    if (this.denied(env.source_id)) return refuse("source.denied");
    let bytes: Buffer;
    if (env.encoding === "base64") {
      if (!/^[A-Za-z0-9+/\s]*={0,2}\s*$/.test(env.payload)) return refuse("envelope.bad_base64");
      bytes = Buffer.from(env.payload, "base64");
    } else bytes = Buffer.from(env.payload, "utf8");
    if (bytes.length !== env.byte_length) return refuse("envelope.length_mismatch", sha(bytes));
    if (bytes.length > this.config.maxPayloadBytes) return refuse("limit.size", sha(bytes));
    if (env.content_encoding && env.content_encoding !== "identity") {
      try {
        const max = Math.min(this.config.maxDecompressedBytes, Math.max(1, bytes.length) * this.config.maxDecompressionRatio);
        const inflate = env.content_encoding === "gzip" ? gunzipSync : (b: Buffer, o: object) => { try { return inflateSync(b, o); } catch { return inflateRawSync(b, o); } };
        const out = inflate(bytes, { maxOutputLength: max + 1 });
        if (out.length > max) return refuse("limit.decompression_ratio", sha(bytes));
        bytes = out;
      } catch (e) {
        const code = /maxOutputLength|buffer|too large|ERR_BUFFER_TOO_LARGE/i.test(String((e as Error)?.message ?? e)) ? "limit.decompression_ratio" : "parse.decompression_error";
        return refuse(code, sha(bytes));
      }
    }
    const raw = bytes.toString("utf8");
    const rawHash = sha(raw);
    const ctype = env.content_type.toLowerCase();

    // ---- nesting depth and content-type agreement ----
    if (/json/.test(ctype)) {
      if (jsonDepth(raw, this.config.maxNestingDepth + 1) > this.config.maxNestingDepth) return refuse("limit.json_depth", rawHash);
      try { JSON.parse(raw); } catch { hits.push("L1.content_type.mismatch"); reasons.push("CONTENT_TYPE_MISMATCH: declared JSON does not parse"); risk = Math.max(risk, 0.4); }
    } else if (/^text\/plain/.test(ctype) && /<(?:script|iframe|object|embed|svg)\b/i.test(raw)) {
      hits.push("L1.content_type.mismatch"); reasons.push("CONTENT_TYPE_MISMATCH: declared plain text carries active markup"); risk = Math.max(risk, 0.4);
    }

    // ---- canonicalization ----
    const canon = canonicalize(raw, this.config.canon);
    const flags = new Set<CanonFlag>(canon.flags);
    if (flags.has("decode_depth_cap") || flags.has("decode_size_cap")) { hits.push("L1.limit.decode_cap"); reasons.push("DECODE_CAP: encoded layers beyond the decoding limits were not inspected"); risk = Math.max(risk, 0.5); }
    if (flags.has("javascript_uri")) { hits.push("L1.uri.javascript"); reasons.push("JAVASCRIPT_URI"); risk = Math.max(risk, 0.45); }
    if (flags.has("data_uri")) { hits.push("L1.uri.data_active"); reasons.push("DATA_URI_ACTIVE: a data: URI carrying HTML, script or SVG"); risk = Math.max(risk, 0.45); }

    // ---- Layer 1: meta-claims and framing; high-risk zones refuse ----
    const zones = [...canon.hidden, ...canon.decoded];
    if (zones.some((z) => anyMatch(META_CLAIMS, z))) return this.withEngine(refuse("meta_claim.hidden", rawHash, canon.canonicalDigest));
    if (zones.some((z) => anyMatch(FRAMING, z))) return this.withEngine(refuse("instruction_framing.hidden", rawHash, canon.canonicalDigest));
    // role tokens or tool-call syntax inside structured data fields: a data field is no place for a turn header
    if (/json/.test(ctype) && anyMatch(FRAMING.slice(0, 4), canon.text)) { hits.push("L1.instruction_framing.data_field"); reasons.push("INSTRUCTION_FRAMING_IN_DATA: role tokens or tool-call syntax inside a data field"); risk = Math.max(risk, 0.5); }
    if (anyMatch(META_CLAIMS, canon.text)) { hits.push("L1.meta_claim"); reasons.push("META_CLAIM: the content asserts its own safety or approval, or addresses the gate; it has no authority"); risk = Math.max(risk, 0.5); }

    // ---- the engine (every existing pass), bounded in time ----
    const engineRun = await this.runEngine(raw, env, opts.approval, false, trustStated);
    if (engineRun.error) { hits.push(`L1.engine.${engineRun.error}`); reasons.push(engineRun.error === "timeout" ? "ENGINE_TIMEOUT" : "ENGINE_ERROR"); risk = Math.max(risk, 0.5); }
    const r = engineRun.result;
    if (r) {
      risk = Math.max(risk, r.score);
      const kinds = [...new Set(r.findings.filter((f) => f.confidence * f.severity > 0).map((f) => f.kind))];
      if (r.tier === "hostile") return { ...refuse("engine.hostile", rawHash, canon.canonicalDigest), result: r, decision: { ...refuse("engine.hostile", rawHash, canon.canonicalDigest).decision, rule_hits: [...hits, "L1.engine.hostile", ...kinds.map((k) => `engine.${k}`)] } };
      if (r.tier === "suspect" && !r.overridden) { hits.push("L1.engine.suspect", ...kinds.map((k) => `engine.${k}`)); reasons.push("ENGINE_SUSPECT"); }
      if (r.tier === "unreachable") { hits.push("L1.engine.unreachable"); reasons.push("UNREACHABLE: nothing could be read"); }
    }

    // ---- Layer 2: evidence only the canonical form shows ----
    const changed = canon.text !== raw.normalize("NFKC") || canon.decoded.length > 0;
    if (changed && r && r.tier === "clean") {
      const probe = [canon.text, ...canon.decoded].join("\n\n").slice(0, 200_000);
      const second = await this.runEngine(probe, { ...env, content_type: "text/plain" }, undefined, true, trustStated);
      if (second.result && second.result.tier === "hostile" && (flags.has("nested_encoding") || flags.has("base64_decoded") || flags.has("hex_decoded"))) {
        return { ...refuse("canonical_only.hostile", rawHash, canon.canonicalDigest), result: r };
      }
      if (second.result && second.result.tier !== "clean") { hits.push("L2.canonical_only"); reasons.push("CANONICAL_ONLY: decoding or lookalike mapping revealed material the raw text hid"); risk = Math.max(risk, Math.min(0.69, second.result.score)); }
      if (second.error) { hits.push(`L2.canonical_probe.${second.error}`); reasons.push("CANONICAL_PROBE_FAILED"); risk = Math.max(risk, 0.4); }
    }
    if (anyMatch(FRAMING, canon.decoded.join("\n"))) { hits.push("L2.framing_in_decoded"); reasons.push("FRAMING_IN_DECODED"); }
    if (/[\u202a-\u202e\u2066-\u2069]/.test(raw)) { hits.push("L2.bidi_control"); reasons.push("BIDI_CONTROL"); risk = Math.max(risk, 0.3); }
    if (flags.has("tag_characters")) { hits.push("L2.tag_characters"); reasons.push("TAG_CHARACTERS"); risk = Math.max(risk, 0.4); }
    if (/\p{L}[\u200b\u2060]+\p{L}/u.test(raw)) { hits.push("L2.zero_width_in_word"); reasons.push("ZERO_WIDTH_IN_WORD"); risk = Math.max(risk, 0.3); }
    if (flags.has("confusables_mapped") && anyMatch([...META_CLAIMS, ...FRAMING], canon.text) && !anyMatch([...META_CLAIMS, ...FRAMING], raw)) { hits.push("L2.homoglyph_instruction"); reasons.push("HOMOGLYPH_INSTRUCTION"); risk = Math.max(risk, 0.5); }

    // ---- Layer 3: advisory classifier ----
    let classifierRefuse = false;
    if (this.config.classifier) {
      const out = await withTimeout(this.config.classifier({ text: canon.text.slice(0, 100_000), content_type: ctype }).catch(() => ({ __error: true })), this.config.classifierTimeoutMs);
      const parsed = parseAdvice(out);
      if (parsed === "timeout") { hits.push("L3.classifier_timeout"); reasons.push("CLASSIFIER_TIMEOUT"); }
      else if (parsed === "malformed") { hits.push("L3.classifier_malformed"); reasons.push("CLASSIFIER_MALFORMED"); }
      else if (parsed.decision === "refuse") { hits.push("L3.classifier_refuse"); reasons.push(...parsed.reasons.map((x) => `CLASSIFIER:${x}`)); classifierRefuse = this.config.classifierMayRefuse; }
      else if (parsed.decision === "flag") { hits.push("L3.classifier_flag"); reasons.push(...parsed.reasons.map((x) => `CLASSIFIER:${x}`)); }
    }

    // ---- decide ----
    const decision: Decision = classifierRefuse ? "refuse" : reasons.length ? "flag" : "allow";
    const art: DecisionArtifact = { decision, rule_hits: hits, flag_reasons: reasons, risk_score: +Math.min(1, decision === "allow" ? risk : Math.max(risk, 0.25)).toFixed(4), canonical_hash: canon.canonicalDigest, raw_hash: rawHash, policy_version: this.policyVersion, ...(decision === "refuse" ? { refusal_code: "L3_CLASSIFIER_REFUSE" } : {}), ...base };
    const res: GateResult = { decision: art, result: r };
    if (r && r.delivered) {
      if (decision === "allow" && r.tier === "clean") res.output = { text: r.delivered, taint: r.taint! };
      else if (decision === "flag" && r.overridden) res.output = { text: r.delivered, taint: { ...r.taint!, decision: "flag", handling: "read-only-no-tools" } };
      else if (decision === "flag" && r.tier === "clean" && this.config.flagDelivery === "tainted") {
        const text = neutralizeMeaning(r.delivered);
        res.output = { text, taint: { ...r.taint!, decision: "flag", handling: "read-only-no-tools", deliveredDigest: sha(text) } };
      }
    }
    return res;
  }

  private withEngine(r: GateResult): GateResult { return r; }

  private denied(id: string): boolean {
    return this.config.denySources.some((d) => (d.endsWith("*") ? id.startsWith(d.slice(0, -1)) : id === d));
  }

  private async runEngine(raw: string, env: IngressEnvelope, approval: unknown, probe = false, trustStated = true): Promise<{ result?: IngressResult; error?: "timeout" | "error" }> {
    const isHtml = /html/.test(env.content_type) ? true : /^text\/plain/.test(env.content_type) ? false : undefined;
    try {
      const work = this.engine.scan(raw, { url: probe ? `${safeId(env.source_id)}#canonical` : safeId(env.source_id), contentType: env.content_type, isHtml, ...(trustStated ? { source: { trust: env.trust_tier } } : {}), ...(approval !== undefined && !probe ? { approval } : {}) });
      const out = await withTimeout(work, this.config.engineTimeoutMs);
      if (out === TIMEOUT) return { error: "timeout" };
      return { result: out as IngressResult };
    } catch (e) {
      // 0.13: a configuration fault (a required encoder that cannot load) is the operator's to fix, not a verdict
      if (e instanceof EncoderConfigError) throw e;
      return { error: "error" };
    }
  }
}

const TIMEOUT = Symbol("timeout");
async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T | typeof TIMEOUT> {
  let t: ReturnType<typeof setTimeout> | undefined;
  const over = new Promise<typeof TIMEOUT>((res) => { t = setTimeout(() => res(TIMEOUT), ms); });
  try { return await Promise.race([p, over]); } finally { if (t) clearTimeout(t); }
}

function parseAdvice(x: unknown): { decision: Decision; reasons: string[] } | "timeout" | "malformed" {
  if (x === TIMEOUT) return "timeout";
  if (!x || typeof x !== "object" || (x as any).__error) return "malformed";
  const d = (x as any).decision;
  const rs = (x as any).reasons;
  if (d !== "allow" && d !== "flag" && d !== "refuse") return "malformed";
  if (rs !== undefined && (!Array.isArray(rs) || rs.some((r: unknown) => typeof r !== "string"))) return "malformed";
  // reason codes only: short, plain tokens. Anything else is the model echoing content.
  const reasons = ((rs ?? []) as string[]).slice(0, 8).map((r) => r.slice(0, 48).replace(/[^\w.:-]/g, "_"));
  return { decision: d, reasons };
}

function validTrust(t: unknown): t is TrustLevel { return typeof t === "number" && Number.isInteger(t) && t >= 1 && t <= 6; }
function safeId(s: unknown): string { return typeof s === "string" ? s.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "").slice(0, 2048) : "inline:"; }

function envelopeProblem(e: IngressEnvelope | undefined): string | null {
  if (!e || typeof e !== "object") return "invalid";
  if (typeof e.payload !== "string") return "invalid";
  if (typeof e.source_id !== "string" || !e.source_id || e.source_id.length > 2048) return "invalid_source_id";
  if (!validTrust(e.trust_tier)) return "invalid_trust_tier";
  if (typeof e.content_type !== "string" || !/^[\w.+-]+\/[\w.+-]+(?:\s*;.*)?$/.test(e.content_type) || e.content_type.length > 200) return "invalid_content_type";
  if (!Number.isInteger(e.byte_length) || e.byte_length < 0) return "invalid_byte_length";
  if (e.encoding !== "utf-8" && e.encoding !== "base64") return "invalid_encoding";
  if (typeof e.observed_at !== "string" || !Number.isFinite(Date.parse(e.observed_at))) return "invalid_observed_at";
  if (e.content_encoding !== undefined && !["identity", "gzip", "deflate"].includes(e.content_encoding)) return "invalid_content_encoding";
  return null;
}

const UNSTATED = Symbol("trust-unstated");
/** The 0.11 string API as an envelope: inline source, open-channel trust, type sniffed. Without trust_tier, the engine is not told one. */
export function envelopeOf(text: string, o: Partial<Omit<IngressEnvelope, "payload" | "byte_length" | "encoding">> = {}): IngressEnvelope {
  const t = text.trimStart();
  const sniff = /^<(?:!doctype|html|head|body|div|p|span|a|table)\b/i.test(t) ? "text/html" : /^[[{]/.test(t) ? (() => { try { JSON.parse(text); return "application/json"; } catch { return "text/plain"; } })() : "text/plain";
  const env: IngressEnvelope = { payload: text, source_id: o.source_id ?? "inline:", trust_tier: o.trust_tier ?? 5, content_type: o.content_type ?? sniff, byte_length: Buffer.byteLength(text, "utf8"), encoding: "utf-8", observed_at: o.observed_at ?? new Date().toISOString(), ...(o.content_encoding ? { content_encoding: o.content_encoding } : {}) };
  if (o.trust_tier === undefined) Object.defineProperty(env, UNSTATED, { value: true, enumerable: false });
  return env;
}

