/**
 * Ingress Pro Rules (DRAFT): an optional, paid, signed feed of extra detection rules.
 *
 * The engine is free and complete without it. With a license key in INGRESS_LICENSE, the same detached daily
 * refresh that keeps the blocklists current also asks the Pro Rules service for the newest rules bundle, checks
 * its signature against the keys pinned in pro-rules-keys.ts, refuses any bundle older than the one it has
 * (rollback), and stores it under the state directory. The engine then loads it as one more detector.
 *
 * What a Pro rule can do is narrow on purpose:
 *   - it can only ADD findings. It can never remove a finding, lower a score, disable a built-in pass or loosen a
 *     threshold. The engine scores each verdict with and without Pro findings and keeps the higher score.
 *   - a rule is a case-insensitive literal list or a bounded regular expression over one scope of the content.
 *
 * Anything wrong (no license, no pinned key, a bad signature, an older bundle, a revoked key, no network) leaves
 * the free rules exactly as they are. Nothing here throws into a scan, blocks a session, or breaks an install.
 *
 * Privacy: the service learns your IP address, a license key (it keeps only its SHA-256), and the feed version you
 * already have. Nothing about what you scan ever leaves your machine. See docs/pro-rules.md.
 */

import { spawn } from "node:child_process";
import { createHash, createPublicKey, createPrivateKey, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { HONEST_USER_AGENT } from "./acquire.js";
import { stateDir } from "./changes.js";
import { PRO_RULES_PUBLIC_KEYS } from "./pro-rules-keys.js";
import { CONTENT_KINDS, type ContentKind, type Detector, type DetectorContext, type Finding } from "./types.js";

export const PRO_FEED_FORMAT = "acepaste-ingress-pro-rules/1";
export const PRO_FEED_ALG = "ecdsa-p256-sha256";
/** placeholder until the owner routes the Worker; INGRESS_PRO_RULES_URL overrides it */
export const PRO_RULES_DEFAULT_URL = "https://ingress-pro-rules.13531nxt.workers.dev";
/** a refresh is due when the last successful check is older than this */
export const PRO_RULES_MAX_AGE_MS = 24 * 3600 * 1000;
/** after any attempt, nothing tries again for this long */
export const PRO_RULES_RETRY_MS = 3600 * 1000;
/** stored rules stop loading when the license has not been confirmed for this long (offline, or revoked while offline) */
export const PRO_RULES_GRACE_MS = 30 * 24 * 3600 * 1000;
/** kind prefix of every Pro finding; the engine uses it to make sure Pro findings can only raise a verdict */
export const PRO_FINDING_PREFIX = "plugin.pro.";

const MAX_FEED_BYTES = 5_000_000;
const MAX_RULES = 5000;
const MAX_PATTERN = 1000;
const MAX_LITERALS = 200;
const MAX_SCAN_CHARS = 512 * 1024;
const MAX_FINDINGS_PER_RULE = 5;

export type ProScope = "visible" | "hidden" | "any" | "decoded" | "raw";
const SCOPES: readonly ProScope[] = ["visible", "hidden", "any", "decoded", "raw"];

export interface ProRule {
  /** stable id: lowercase letters, digits, dot, dash, underscore */
  id: string;
  /** a regular expression (flags from i, m, s, u only) or a list of literals matched case-insensitively; one of the two */
  regex?: string;
  flags?: string;
  any?: string[];
  scope: ProScope;
  /** only for these content kinds; all when absent */
  kinds?: ContentKind[];
  confidence: number;
  severity: number;
  message: string;
}

export interface ProBundle {
  feed_version: number;
  policy_version: string;
  issued_at: string;
  rules: ProRule[];
}

export interface SignedFeed {
  format: typeof PRO_FEED_FORMAT;
  alg: typeof PRO_FEED_ALG;
  /** first 16 hex characters of sha256 over the signer's SPKI public key (same as receipt keyIds) */
  key_id: string;
  /** base64url of the bundle's UTF-8 JSON; the signature covers these exact bytes, so no canonical form is needed */
  payload: string;
  /** ECDSA P-256 over SHA-256 of the payload bytes, IEEE P1363 encoding, base64url */
  signature: string;
}

export function keyIdOf(pub: KeyObject): string {
  return createHash("sha256").update(pub.export({ type: "spki", format: "der" })).digest("hex").slice(0, 16);
}

/** Sign a bundle (tests and tools; production signing runs offline in tools/pro-rules/sign.mjs, which does the same). */
export function signProBundle(bundle: ProBundle, privateKeyPem: string): SignedFeed {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("Pro Rules signing key must be ECDSA P-256");
  const bytes = Buffer.from(JSON.stringify(bundle), "utf8");
  return {
    format: PRO_FEED_FORMAT, alg: PRO_FEED_ALG, key_id: keyIdOf(createPublicKey(key)),
    payload: bytes.toString("base64url"),
    signature: cryptoSign("sha256", bytes, { key, dsaEncoding: "ieee-p1363" }).toString("base64url"),
  };
}

export type VerifyResult = { ok: true; bundle: ProBundle; keyId: string } | { ok: false; reason: string };

/** Check a signed feed against the pinned keys and the bundle's shape. Never throws. */
export function verifyProFeed(text: string, keys: readonly string[] = PRO_RULES_PUBLIC_KEYS): VerifyResult {
  try {
    if (!keys.length) return { ok: false, reason: "no signing key pinned in this build" };
    if (text.length > MAX_FEED_BYTES) return { ok: false, reason: "feed too large" };
    const f = JSON.parse(text) as Partial<SignedFeed>;
    if (f.format !== PRO_FEED_FORMAT || f.alg !== PRO_FEED_ALG) return { ok: false, reason: "unknown feed format" };
    if (typeof f.payload !== "string" || typeof f.signature !== "string" || typeof f.key_id !== "string") return { ok: false, reason: "malformed feed" };
    const bytes = Buffer.from(f.payload, "base64url");
    const sig = Buffer.from(f.signature, "base64url");
    let signer: string | undefined;
    for (const pem of keys) {
      const pub = createPublicKey(pem);
      const id = keyIdOf(pub);
      if (id !== f.key_id) continue;
      if (cryptoVerify("sha256", bytes, { key: pub, dsaEncoding: "ieee-p1363" }, sig)) { signer = id; break; }
    }
    if (!signer) return { ok: false, reason: "bad signature" };
    const bundle = JSON.parse(bytes.toString("utf8")) as ProBundle;
    const shape = bundleProblem(bundle);
    if (shape) return { ok: false, reason: shape };
    return { ok: true, bundle, keyId: signer };
  } catch (e) { return { ok: false, reason: `unreadable feed (${(e as Error).message ?? "error"})` }; }
}

function bundleProblem(b: ProBundle): string | undefined {
  if (!b || typeof b !== "object") return "bundle is not an object";
  if (!Number.isSafeInteger(b.feed_version) || b.feed_version < 1) return "feed_version must be a positive integer";
  if (typeof b.policy_version !== "string" || !b.policy_version) return "policy_version missing";
  if (typeof b.issued_at !== "string" || !Number.isFinite(Date.parse(b.issued_at))) return "issued_at missing";
  if (!Array.isArray(b.rules) || b.rules.length > MAX_RULES) return "rules must be an array of at most 5000";
  return undefined;
}

interface CompiledRule { rule: ProRule; test: (s: string) => { index: number; length: number } | undefined }

/** Turn rules into matchers. A rule that is malformed is skipped, never loosened into something broader. */
export function compileProRules(rules: readonly ProRule[]): { compiled: CompiledRule[]; skipped: string[] } {
  const compiled: CompiledRule[] = [];
  const skipped: string[] = [];
  for (const r of rules) {
    try {
      if (!r || typeof r.id !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(r.id)) throw new Error("bad id");
      if (!SCOPES.includes(r.scope)) throw new Error("bad scope");
      for (const k of ["confidence", "severity"] as const) if (typeof r[k] !== "number" || !(r[k] >= 0 && r[k] <= 1)) throw new Error(`bad ${k}`);
      if (typeof r.message !== "string") throw new Error("bad message");
      if (r.kinds !== undefined && (!Array.isArray(r.kinds) || r.kinds.some((k) => !(CONTENT_KINDS as readonly string[]).includes(k)))) throw new Error("bad kinds");
      if ((r.regex === undefined) === (r.any === undefined)) throw new Error("needs exactly one of regex or any");
      if (r.regex !== undefined) {
        const flags = r.flags ?? "i";
        if (typeof r.regex !== "string" || !r.regex || r.regex.length > MAX_PATTERN || !/^[imsu]*$/.test(flags)) throw new Error("bad regex");
        const re = new RegExp(r.regex, flags);
        compiled.push({ rule: r, test: (s) => { const m = re.exec(s); return m ? { index: m.index, length: m[0].length } : undefined; } });
      } else {
        const lits = r.any!;
        if (!Array.isArray(lits) || !lits.length || lits.length > MAX_LITERALS || lits.some((l) => typeof l !== "string" || !l || l.length > MAX_PATTERN)) throw new Error("bad any");
        const lower = lits.map((l) => l.toLowerCase());
        compiled.push({ rule: r, test: (s) => {
          const ls = s.toLowerCase();
          for (const l of lower) { const i = ls.indexOf(l); if (i >= 0) return { index: i, length: l.length }; }
          return undefined;
        } });
      }
    } catch (e) { skipped.push(`${typeof r?.id === "string" ? r.id : "?"}: ${(e as Error).message}`); }
  }
  return { compiled, skipped };
}

function safeExcerpt(s: string, at: number, len: number): string {
  const start = Math.max(0, at - 40);
  return s.slice(start, Math.min(s.length, at + Math.min(len, 120) + 40))
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u{e0000}-\u{e007f}]/gu, "·");
}

/** A detector that runs a verified bundle. Its findings are kind `plugin.pro.<rule id>`. */
export function proRulesDetector(bundle: ProBundle): Detector {
  const { compiled } = compileProRules(bundle.rules);
  return {
    name: "pro",
    version: `${bundle.policy_version}+${bundle.feed_version}`,
    run(ctx: DetectorContext): Finding[] {
      const out: Finding[] = [];
      for (const { rule, test } of compiled) {
        if (rule.kinds && !rule.kinds.includes(ctx.contentKind)) continue;
        const targets: Array<{ text: string; where: string; hidden: boolean }> = [];
        if (rule.scope === "raw") targets.push({ text: ctx.raw, where: "raw", hidden: false });
        else if (rule.scope === "decoded") ctx.decodedPayloads.forEach((p, i) => targets.push({ text: p, where: `decoded[${i}]`, hidden: true }));
        else for (const s of ctx.segments) {
          const hidden = s.visibility !== "visible";
          if ((rule.scope === "visible" && hidden) || (rule.scope === "hidden" && !hidden)) continue;
          targets.push({ text: s.text, where: s.path, hidden });
        }
        let n = 0;
        for (const t of targets) {
          if (n >= MAX_FINDINGS_PER_RULE) break;
          const text = t.text.length > MAX_SCAN_CHARS ? t.text.slice(0, MAX_SCAN_CHARS) : t.text;
          const m = test(text);
          if (!m) continue;
          n++;
          out.push({
            pass: "plugin", kind: `${PRO_FINDING_PREFIX}${rule.id}` as Finding["kind"],
            confidence: rule.confidence, severity: rule.severity,
            message: `Pro rule ${rule.id}: ${rule.message.slice(0, 300)}`,
            excerpt: safeExcerpt(text, m.index, m.length), location: t.where, inHidden: t.hidden || undefined, action: "none",
          });
        }
      }
      return out;
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// license and local state

/** The license key, from INGRESS_LICENSE or the file named by INGRESS_LICENSE_FILE. Never logged or written. */
export function licenseKey(env: Record<string, string | undefined> = process.env): string | undefined {
  let k = (env.INGRESS_LICENSE ?? "").trim();
  if (!k && env.INGRESS_LICENSE_FILE) { try { k = readFileSync(env.INGRESS_LICENSE_FILE, "utf8").trim(); } catch { /* no file, no license */ } }
  return k && /^[A-Za-z0-9-]{8,128}$/.test(k) ? k : undefined;
}

/** Pro Rules are on when a license is set, unless INGRESS_PRO_RULES is off, 0, false or no. */
export function proRulesOn(env: Record<string, string | undefined> = process.env): boolean {
  return !!licenseKey(env) && !/^(off|0|false|no)$/i.test((env.INGRESS_PRO_RULES ?? "").trim());
}

export function proRulesDir(env: Record<string, string | undefined> = process.env): string {
  return join(stateDir(env as NodeJS.ProcessEnv), "pro-rules");
}

interface ProState { max_feed_version?: number; checked_at?: string; last_outcome?: string; key_id?: string }

function readState(dir: string): ProState {
  try { return JSON.parse(readFileSync(join(dir, "state.json"), "utf8")) as ProState; } catch { return {}; }
}
function writePrivate(path: string, text: string) {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  renameSync(tmp, path);
}
function writeState(dir: string, s: ProState) { mkdirSync(dir, { recursive: true, mode: 0o700 }); writePrivate(join(dir, "state.json"), JSON.stringify(s, null, 2) + "\n"); }

export type LoadResult = { detector?: Detector; feedVersion?: number; reason: string };

let loadCache: { key: string; result: LoadResult } | undefined;
const noticed = new Set<string>();

/** One line per reason per process, only when a license is set: the free path stays silent. */
export function proRulesNotice(reason: string, log: (line: string) => void = (l) => process.stderr.write(l + "\n")) {
  if (noticed.has(reason)) return;
  noticed.add(reason);
  log(`ingress: Pro Rules not loaded (${reason}); the free rules are in use`);
}

/**
 * Load the stored, verified bundle as a detector. Returns no detector (with the reason) when there is no license,
 * no stored feed, no pinned key, a bad signature, or the license has not been confirmed within the grace period.
 */
export function loadProRules(o: { env?: Record<string, string | undefined>; dir?: string; keys?: readonly string[]; now?: () => number } = {}): LoadResult {
  try {
    const env = o.env ?? process.env;
    if (!proRulesOn(env)) return { reason: "no-license" };
    const dir = o.dir ?? proRulesDir(env);
    const feedPath = join(dir, "feed.json");
    if (!existsSync(feedPath)) return { reason: "no feed downloaded yet" };
    const st = readState(dir);
    const now = o.now?.() ?? Date.now();
    const checked = st.checked_at ? Date.parse(st.checked_at) : NaN;
    if (!Number.isFinite(checked) || now - checked > PRO_RULES_GRACE_MS) return { reason: "license not confirmed in 30 days" };
    const cacheKey = `${feedPath}:${statSync(feedPath).mtimeMs}:${(o.keys ?? PRO_RULES_PUBLIC_KEYS).length}`;
    if (loadCache?.key === cacheKey && !o.keys) return loadCache.result;
    const v = verifyProFeed(readFileSync(feedPath, "utf8"), o.keys);
    const result: LoadResult = v.ok ? { detector: proRulesDetector(v.bundle), feedVersion: v.bundle.feed_version, reason: "loaded" } : { reason: v.reason };
    if (!o.keys) loadCache = { key: cacheKey, result };
    return result;
  } catch (e) { return { reason: `error (${(e as Error).message ?? "unknown"})` }; }
}

// ---------------------------------------------------------------------------------------------------------------
// refresh

export type ProUpdateStatus = "updated" | "unchanged" | "off" | "no-key-pinned" | "revoked" | "rate-limited" | "unavailable" | "bad-signature" | "rollback" | "error";
export interface ProUpdateOutcome { status: ProUpdateStatus; feedVersion?: number; detail?: string }

type FetchLike = (url: string, init: { headers: Record<string, string>; signal: AbortSignal }) => Promise<{ status: number; text(): Promise<string> }>;

/**
 * Ask the service for a newer bundle and store it if it verifies and is newer than anything seen before.
 * A revoked or unknown key removes the stored rules. Network trouble keeps them.
 */
export async function updateProRules(o: { env?: Record<string, string | undefined>; dir?: string; keys?: readonly string[]; fetchImpl?: FetchLike; now?: () => number } = {}): Promise<ProUpdateOutcome> {
  const env = o.env ?? process.env;
  const dir = o.dir ?? proRulesDir(env);
  const keys = o.keys ?? PRO_RULES_PUBLIC_KEYS;
  const now = o.now?.() ?? Date.now();
  const finish = (out: ProUpdateOutcome, confirmed: boolean): ProUpdateOutcome => {
    try {
      const st = readState(dir);
      writeState(dir, { ...st, ...(confirmed ? { checked_at: new Date(now).toISOString() } : {}), last_outcome: `${new Date(now).toISOString()} ${out.status}${out.detail ? ` (${out.detail})` : ""}`, ...(out.feedVersion && out.status === "updated" ? { max_feed_version: Math.max(out.feedVersion, st.max_feed_version ?? 0) } : {}) });
    } catch { /* state is best effort */ }
    return out;
  };
  const key = licenseKey(env);
  if (!key || !proRulesOn(env)) return { status: "off" };
  if (!keys.length) return finish({ status: "no-key-pinned" }, false);
  const feedPath = join(dir, "feed.json");
  // `have` is the high-water mark (rollback floor); `since` is what is actually stored, so a lost feed is fetched again
  let have = readState(dir).max_feed_version ?? 0;
  let since = 0;
  if (existsSync(feedPath)) { const cur = verifyProFeed(readFileSync(feedPath, "utf8"), keys); if (cur.ok) { since = cur.bundle.feed_version; have = Math.max(have, since); } }
  const base = (env.INGRESS_PRO_RULES_URL || PRO_RULES_DEFAULT_URL).replace(/\/+$/, "");
  let res: { status: number; text(): Promise<string> };
  try {
    res = await (o.fetchImpl ?? (fetch as unknown as FetchLike))(`${base}/v1/rules?since=${since}`, {
      headers: { authorization: `Bearer ${key}`, "user-agent": HONEST_USER_AGENT, accept: "application/json" },
      signal: AbortSignal.timeout(20_000),
    });
  } catch (e) { return finish({ status: "unavailable", detail: (e as Error).name === "TimeoutError" ? "timeout" : "network" }, false); }
  if (res.status === 401 || res.status === 403) {
    try { unlinkSync(feedPath); } catch { /* nothing stored */ }
    loadCache = undefined;
    return finish({ status: "revoked", detail: `HTTP ${res.status}` }, false);
  }
  if (res.status === 429) return finish({ status: "rate-limited" }, false);
  if (res.status === 204 || res.status === 304) return finish({ status: "unchanged", feedVersion: have || undefined }, true);
  if (res.status !== 200) return finish({ status: "unavailable", detail: `HTTP ${res.status}` }, false);
  let text: string;
  try { text = await res.text(); } catch { return finish({ status: "unavailable", detail: "body" }, false); }
  const v = verifyProFeed(text, keys);
  if (!v.ok) return finish({ status: "bad-signature", detail: v.reason }, false);
  if (v.bundle.feed_version < have) return finish({ status: "rollback", feedVersion: v.bundle.feed_version, detail: `have ${have}` }, true);
  if (v.bundle.feed_version === have && existsSync(feedPath)) return finish({ status: "unchanged", feedVersion: have }, true);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writePrivate(feedPath, text);
  loadCache = undefined;
  return finish({ status: "updated", feedVersion: v.bundle.feed_version }, true);
}

export function proRulesRefreshDue(dir: string, now: number): boolean {
  const st = readState(dir);
  const at = st.checked_at ? Date.parse(st.checked_at) : NaN;
  return !Number.isFinite(at) || now - at > PRO_RULES_MAX_AGE_MS || !existsSync(join(dir, "feed.json"));
}

function claimRefresh(dir: string, now: number): boolean {
  const lock = join(dir, ".refresh-attempt");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (let i = 0; i < 2; i++) {
    try { writeFileSync(lock, `${new Date(now).toISOString()} pid ${process.pid}\n`, { flag: "wx", mode: 0o600 }); return true; }
    catch {
      let at: number;
      try { at = Date.parse(readFileSync(lock, "utf8").split(" ")[0]); } catch { return false; }
      if (Number.isFinite(at) && now - at < PRO_RULES_RETRY_MS) return false;
      try { unlinkSync(lock); } catch { return false; }
    }
  }
  return false;
}

export type ProRefreshStart = "started" | "off" | "fresh" | "recently-tried" | "failed";

/** Start `ingress pro-rules update --quiet` detached when due. Returns at once and never throws. Silent without a license. */
export function startProRulesRefresh(o: { dir?: string; env?: Record<string, string | undefined>; now?: () => number; cli?: string; spawnImpl?: (command: string, args: string[]) => void } = {}): ProRefreshStart {
  try {
    const env = o.env ?? process.env;
    if (!proRulesOn(env)) return "off";
    const dir = o.dir ?? proRulesDir(env);
    const now = o.now?.() ?? Date.now();
    if (!proRulesRefreshDue(dir, now)) return "fresh";
    if (!claimRefresh(dir, now)) return "recently-tried";
    const cli = o.cli ?? fileURLToPath(new URL("./cli.js", import.meta.url));
    if (!o.spawnImpl && !existsSync(cli)) return "failed";
    const run = o.spawnImpl ?? ((command: string, args: string[]) => {
      const child = spawn(command, args, { detached: true, stdio: "ignore", env: { ...process.env } });
      child.on("error", () => { /* the stored rules stay as they were */ });
      child.unref();
    });
    run(process.execPath, [cli, "pro-rules", "update", "--quiet"]);
    return "started";
  } catch { return "failed"; }
}

/**
 *   ingress pro-rules update [--quiet]   fetch the newest signed bundle now
 *   ingress pro-rules status             show whether Pro Rules are loaded (never prints the key)
 */
export async function proRulesCommand(args: string[]): Promise<void> {
  const quiet = args.includes("--quiet");
  if (args[0] === "update") {
    const out = await updateProRules();
    if (!quiet) console.log(out.status === "off" ? "Pro Rules are off: set INGRESS_LICENSE to your license key" : `pro rules: ${out.status}${out.feedVersion ? ` (feed ${out.feedVersion})` : ""}${out.detail ? ` ${out.detail}` : ""}`);
    return;
  }
  const l = loadProRules();
  const st = readState(proRulesDir());
  console.log(l.detector ? `Pro Rules loaded: feed ${l.feedVersion}` : `Pro Rules not loaded: ${l.reason}`);
  if (st.last_outcome) console.log(`last update: ${st.last_outcome}`);
}
