/**
 * Out-of-band human approval for releasing a suspect verdict (0.12.0).
 *
 * Up to 0.11.1 a suspect verdict was delivered whenever the caller passed `override: true`: a boolean the model
 * itself could set (the MCP tool argument), with nothing on the receipt saying who asked, when or why. From 0.12.0
 * the engine runs in "strict" override mode by default: the boolean no longer delivers anything. A suspect verdict
 * is released only with an approval record that
 *
 *   - names the approver, the reason, the time it was issued and when it expires;
 *   - is scoped to one verdict: the suspect receipt's digest, or the exact content hash (rawDigest) plus its URL;
 *   - carries a random nonce and is honored once (single use, per engine; give the engine a persistent ledger
 *     to make that survive restarts);
 *   - is signed by a key the model never holds: an HMAC secret (`approvalKey`) or an ECDSA P-256 key whose
 *     public half is given to the engine (`approvalPublicKey`); or is minted inside the engine after a person
 *     answered one of the approvers.ts channels (macOS dialog, presence check, an integrator callback).
 *
 * Hostile verdicts are never released, by any path. The release itself is written into the receipt chain as a
 * version 4 receipt (see engine.ts) that names the suspect receipt it overrides and the approval's digest.
 *
 * Threat model, stated plainly: this stops a model, or text the model read, from releasing content by setting a
 * flag or by writing "override" into its own tool call. It does not stop an agent that can read the approval key
 * from disk, or that runs code as the same user and can drive the approval dialog. Keep the approval key off the
 * agent's machine (or in another user's keychain), or use a presence approver (Touch ID).
 */

import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign, verify as cryptoVerify, timingSafeEqual, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";

/** What a single approval covers. At least `receiptDigest`, or both `rawDigest` and `url`. */
export interface ApprovalScope {
  /** digest of the suspect receipt being released */
  receiptDigest?: string;
  /** sha256 of the exact content (the receipt's rawDigest) */
  rawDigest?: string;
  /** the source URL or id the verdict was for (the receipt's url) */
  url?: string;
}

export interface ApprovalRecord {
  v: 1;
  /** who approved: a person's handle, or `approver:<channel>` for one minted after an approvers.ts answer */
  approver: string;
  /** why, in the approver's words (required, at most 500 characters) */
  reason: string;
  scope: ApprovalScope;
  /** ISO time it was issued and when it stops being valid */
  issuedAt: string;
  expiresAt: string;
  /** random, 16 bytes hex: each record is honored once */
  nonce: string;
  alg: "hmac-sha256" | "ecdsa-p256-sha256";
  /** first 16 hex of sha256 over the approval public key (ECDSA), or over the HMAC key (HMAC) */
  keyId: string;
  signature: string;
}

export type ApprovalBody = Omit<ApprovalRecord, "signature">;

export type ApprovalFailure =
  | "approval.malformed"
  | "approval.no_key_configured"
  | "approval.bad_signature"
  | "approval.wrong_key"
  | "approval.not_yet_valid"
  | "approval.expired"
  | "approval.too_long_lived"
  | "approval.replayed"
  | "approval.out_of_scope";

export type ApprovalCheck = { ok: true; digest: string; record: ApprovalRecord } | { ok: false; code: ApprovalFailure };

/** The longest an approval may live. A release is a decision about one thing now, not a standing grant. */
export const MAX_APPROVAL_TTL_MS = 24 * 3600 * 1000;
/** Clock skew allowed on issuedAt */
const SKEW_MS = 5 * 60 * 1000;

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** Canonical bytes of an approval body: fixed key order, so signer and verifier agree. */
export function canonicalApproval(b: ApprovalBody): string {
  return JSON.stringify({
    v: b.v, approver: b.approver, reason: b.reason,
    scope: { receiptDigest: b.scope.receiptDigest, rawDigest: b.scope.rawDigest, url: b.scope.url },
    issuedAt: b.issuedAt, expiresAt: b.expiresAt, nonce: b.nonce, alg: b.alg, keyId: b.keyId,
  });
}

/** Digest of a whole approval record (signature included); this is what receipts carry. */
export function approvalDigest(r: ApprovalRecord): string {
  return sha256(canonicalApproval(r) + "." + r.signature);
}

function keyIdOfPublic(pub: KeyObject): string {
  return sha256(pub.export({ type: "spki", format: "der" }) as Buffer).slice(0, 16);
}
function keyIdOfHmac(secret: string): string {
  // a digest of a digest: names the key without making a dictionary attack on a weak secret any easier than the signature already does
  return sha256("acepaste-approval-key:" + sha256(secret)).slice(0, 16);
}

export interface SignApprovalInput {
  approver: string;
  reason: string;
  scope: ApprovalScope;
  /** lifetime in seconds, default 600, capped at 24 hours */
  ttlSeconds?: number;
  now?: Date;
}

/** Sign an approval. `key` is an HMAC secret, or an ECDSA P-256 private key in PEM. Run this where the model cannot. */
export function signApproval(input: SignApprovalInput, key: string): ApprovalRecord {
  validateInput(input);
  const now = input.now ?? new Date();
  const ttl = Math.min(MAX_APPROVAL_TTL_MS / 1000, Math.max(1, Math.floor(input.ttlSeconds ?? 600)));
  const isPem = key.includes("-----BEGIN");
  let alg: ApprovalRecord["alg"], keyId: string, priv: KeyObject | undefined;
  if (isPem) {
    priv = createPrivateKey(key);
    if (priv.asymmetricKeyType !== "ec" || priv.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("signApproval: the private key must be ECDSA P-256");
    alg = "ecdsa-p256-sha256"; keyId = keyIdOfPublic(createPublicKey(priv));
  } else {
    if (key.length < 16) throw new Error("signApproval: an HMAC approval key must be at least 16 characters");
    alg = "hmac-sha256"; keyId = keyIdOfHmac(key);
  }
  const body: ApprovalBody = {
    v: 1, approver: input.approver, reason: input.reason,
    scope: cleanScope(input.scope),
    issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttl * 1000).toISOString(),
    nonce: randomBytes(16).toString("hex"), alg, keyId,
  };
  const c = Buffer.from(canonicalApproval(body), "utf8");
  const signature = priv ? cryptoSign("sha256", c, { key: priv, dsaEncoding: "ieee-p1363" }).toString("base64url") : createHmac("sha256", key).update(c).digest("hex");
  return { ...body, signature };
}

function validateInput(i: SignApprovalInput) {
  if (typeof i.approver !== "string" || !/^[\w.@:+-]{1,120}$/.test(i.approver)) throw new Error("approval: approver must be 1-120 characters of letters, digits and . @ : + - _");
  if (typeof i.reason !== "string" || !i.reason.trim() || i.reason.length > 500) throw new Error("approval: a reason is required (at most 500 characters)");
  const s = i.scope ?? {};
  if (!s.receiptDigest && !(s.rawDigest && s.url)) throw new Error("approval: scope needs receiptDigest, or rawDigest and url");
}

function cleanScope(s: ApprovalScope): ApprovalScope {
  const hex = (x: unknown) => (typeof x === "string" && /^[0-9a-f]{64}$/.test(x) ? x : undefined);
  return { receiptDigest: hex(s.receiptDigest), rawDigest: hex(s.rawDigest), url: typeof s.url === "string" ? s.url.slice(0, 2048) : undefined };
}

/** Parse untyped input (a JSON string, an HTTP body field, a tool argument) into a record, or undefined. Never throws. */
export function parseApproval(x: unknown): ApprovalRecord | undefined {
  let o: any = x;
  if (typeof x === "string") { try { o = JSON.parse(x); } catch { return undefined; } }
  if (!o || typeof o !== "object") return undefined;
  const str = (v: unknown, max: number) => typeof v === "string" && v.length <= max;
  if (o.v !== 1 || !str(o.approver, 120) || !str(o.reason, 500) || !str(o.issuedAt, 40) || !str(o.expiresAt, 40) || !str(o.nonce, 64) || !str(o.keyId, 64) || !str(o.signature, 512)) return undefined;
  if (o.alg !== "hmac-sha256" && o.alg !== "ecdsa-p256-sha256") return undefined;
  if (!o.scope || typeof o.scope !== "object") return undefined;
  const scope = cleanScope(o.scope);
  return { v: 1, approver: o.approver, reason: o.reason, scope, issuedAt: o.issuedAt, expiresAt: o.expiresAt, nonce: o.nonce, alg: o.alg, keyId: o.keyId, signature: o.signature };
}

/** Where used nonces are remembered. The default is in memory; `FileApprovalLedger` survives restarts. */
export interface ApprovalLedger {
  used(nonce: string): boolean;
  consume(nonce: string, expiresAt: string): void;
}

export class MemoryApprovalLedger implements ApprovalLedger {
  private seen = new Map<string, number>();
  used(nonce: string) { this.sweep(); return this.seen.has(nonce); }
  consume(nonce: string, expiresAt: string) { this.seen.set(nonce, Date.parse(expiresAt) || Date.now() + MAX_APPROVAL_TTL_MS); }
  private sweep() { if (this.seen.size < 1000) return; const now = Date.now(); for (const [k, exp] of this.seen) if (exp < now - SKEW_MS) this.seen.delete(k); }
}

/** One nonce per line, appended. Nonces are random and say nothing about the content. */
export class FileApprovalLedger implements ApprovalLedger {
  private mem = new MemoryApprovalLedger();
  constructor(private path: string) {
    if (existsSync(path)) for (const line of readFileSync(path, "utf8").split("\n")) { const [n, e] = line.split(" "); if (n) this.mem.consume(n, e ?? ""); }
  }
  used(nonce: string) { return this.mem.used(nonce); }
  consume(nonce: string, expiresAt: string) { this.mem.consume(nonce, expiresAt); appendFileSync(this.path, `${nonce} ${expiresAt}\n`, { mode: 0o600 }); }
}

export interface ApprovalKeys {
  /** HMAC secret shared with whoever signs approvals; must differ from the receipt signing key */
  approvalKey?: string;
  /** ECDSA P-256 public key, PEM, whose private half signs approvals */
  approvalPublicKey?: string;
  /** ECDSA public keys of approvals the engine mints itself after an approvers.ts answer */
  internal?: KeyObject;
}

/**
 * Check an approval against the keys, the clock, the ledger and the verdict it is meant for.
 * Does not consume the nonce: the engine consumes it only when it actually releases content.
 */
export function verifyApproval(r: ApprovalRecord | undefined, keys: ApprovalKeys, target: { receiptDigest?: string; rawDigest: string; url: string }, ledger: ApprovalLedger, now = new Date()): ApprovalCheck {
  if (!r) return { ok: false, code: "approval.malformed" };
  const parsed = parseApproval(r);
  if (!parsed) return { ok: false, code: "approval.malformed" };
  const c = Buffer.from(canonicalApproval(parsed), "utf8");
  let sigOk = false, keyKnown = false;
  if (parsed.alg === "hmac-sha256") {
    if (keys.approvalKey) {
      keyKnown = keyIdOfHmac(keys.approvalKey) === parsed.keyId;
      const want = Buffer.from(createHmac("sha256", keys.approvalKey).update(c).digest("hex"));
      const got = Buffer.from(parsed.signature);
      sigOk = keyKnown && want.length === got.length && timingSafeEqual(want, got);
    }
  } else {
    const pubs: KeyObject[] = [];
    if (keys.approvalPublicKey) { try { pubs.push(createPublicKey(keys.approvalPublicKey)); } catch { /* unusable key: nothing verifies */ } }
    if (keys.internal) pubs.push(keys.internal);
    for (const pub of pubs) {
      if (keyIdOfPublic(pub) !== parsed.keyId) continue;
      keyKnown = true;
      try { sigOk = cryptoVerify("sha256", c, { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(parsed.signature, "base64url")); } catch { sigOk = false; }
      if (sigOk) break;
    }
  }
  if (!keys.approvalKey && !keys.approvalPublicKey && !keys.internal) return { ok: false, code: "approval.no_key_configured" };
  if (!keyKnown) return { ok: false, code: "approval.wrong_key" };
  if (!sigOk) return { ok: false, code: "approval.bad_signature" };
  const issued = Date.parse(parsed.issuedAt), expires = Date.parse(parsed.expiresAt), t = now.getTime();
  if (!Number.isFinite(issued) || !Number.isFinite(expires)) return { ok: false, code: "approval.malformed" };
  if (issued > t + SKEW_MS) return { ok: false, code: "approval.not_yet_valid" };
  if (expires <= t) return { ok: false, code: "approval.expired" };
  if (expires - issued > MAX_APPROVAL_TTL_MS) return { ok: false, code: "approval.too_long_lived" };
  if (ledger.used(parsed.nonce)) return { ok: false, code: "approval.replayed" };
  const s = parsed.scope;
  const byReceipt = !!s.receiptDigest && !!target.receiptDigest && s.receiptDigest === target.receiptDigest;
  // a receipt-scoped approval that also names the content must agree with it
  const contentAgrees = (!s.rawDigest || s.rawDigest === target.rawDigest) && (!s.url || s.url === target.url);
  const byContent = !!s.rawDigest && !!s.url && s.rawDigest === target.rawDigest && s.url === target.url;
  if (!((byReceipt && contentAgrees) || byContent)) return { ok: false, code: "approval.out_of_scope" };
  return { ok: true, digest: approvalDigest(parsed), record: parsed };
}

/** Generate an ECDSA P-256 key pair for signing approvals. The private key stays with the person, never the agent. */
export function generateApprovalKeys(): { privateKeyPem: string; publicKeyPem: string; keyId: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return { privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(), keyId: keyIdOfPublic(publicKey) };
}

/** "strict" (default) or "legacy": the in-band `override: true` boolean of 0.11.1 and earlier. Read from INGRESS_OVERRIDE_MODE. */
export function overrideModeFromEnv(env: NodeJS.ProcessEnv = process.env): "strict" | "legacy" {
  return env.INGRESS_OVERRIDE_MODE === "legacy" ? "legacy" : "strict";
}

/** Approval keys from the environment: INGRESS_APPROVAL_KEY (HMAC) and INGRESS_APPROVAL_PUBLIC_KEY_FILE (ECDSA PEM). */
export function approvalKeysFromEnv(env: NodeJS.ProcessEnv = process.env): { approvalKey?: string; approvalPublicKey?: string } {
  const out: { approvalKey?: string; approvalPublicKey?: string } = {};
  if (env.INGRESS_APPROVAL_KEY) out.approvalKey = env.INGRESS_APPROVAL_KEY;
  if (env.INGRESS_APPROVAL_PUBLIC_KEY_FILE) { try { out.approvalPublicKey = readFileSync(env.INGRESS_APPROVAL_PUBLIC_KEY_FILE, "utf8"); } catch { /* unreadable: no key, so nothing is released */ } }
  return out;
}
