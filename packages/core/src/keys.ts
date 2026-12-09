/**
 * Receipt signing keys: storage, loading and rotation (0.12.0).
 *
 *   - Keys live in ~/.acepaste-ingress/keys/ (0700; INGRESS_KEY_DIR overrides), outside the state folder:
 *     signing-<kid>.key (0600), signing-<kid>.pub, and keyring.json (public keys with not_before / not_after,
 *     revoked key ids, the active key id).
 *   - `generateKeyFiles` writes them and returns only the key id, fingerprint, time and paths; the private PEM is
 *     returned only when asked for (`--print-private`).
 *   - The private key file is written atomically (`writePrivateKeyFile`): a 0600 temp file created with 'wx' in the same
 *     folder, written, fsynced, closed, renamed onto the final path, then the folder is fsynced where supported. Any
 *     error unlinks the temp file, so a partial key file is never left and an existing target is never truncated.
 *   - `loadSigningKey` refuses a private key file that is group- or world-readable, not owned by the current user,
 *     or in a world-writable folder without the sticky bit (POSIX), unless loose permissions are allowed explicitly
 *     (--allow-loose-key-perms / INGRESS_ALLOW_LOOSE_KEY_PERMS=1). A key given as a raw environment variable
 *     works but warns. At load it must be ECDSA P-256; its kid is derived and must match the keyring's active kid
 *     when a keyring is present.
 *   - kid keeps the 0.11.1 format: the first 16 hex of sha256 over the SPKI DER public key, so old receipts verify.
 *   - `verifyWithKeyring` checks a receipt against a keyring: unknown or revoked kid is rejected, and the key must
 *     have been valid at the receipt's issuedAt. A receipt without a kid verifies only against an explicitly
 *     supplied legacy key, reported as legacy_key_verified.
 *
 * Errors never include key bytes.
 */

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, statSync, writeFileSync, writeSync, renameSync, unlinkSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { IngressEngine } from "./engine.js";
import type { TaintReceipt } from "./types.js";
import { generateApprovalKeys } from "./approval.js";

export interface KeyringEntry {
  kid: string;
  public_key_pem: string;
  /** ISO time from which receipts signed by this key are valid */
  not_before?: string;
  /** ISO time after which they are not */
  not_after?: string;
  revoked?: boolean;
  created_at?: string;
}
export interface Keyring { active?: string; keys: KeyringEntry[]; revoked?: string[] }

export class KeyError extends Error { constructor(message: string, readonly code: string) { super(message); } }

export function defaultKeyDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.INGRESS_KEY_DIR || join(homedir(), ".acepaste-ingress", "keys");
}

const kidOf = (pub: KeyObject) => IngressEngine.keyIdOf(pub);
const fingerprintOf = (pub: KeyObject) => createHash("sha256").update(pub.export({ type: "spki", format: "der" })).digest("hex");

/** Permission problems with a private key file (POSIX). Empty on Windows, where the mode bits mean nothing. */
export function keyFileProblems(path: string): string[] {
  if (process.platform === "win32") return [];
  const out: string[] = [];
  const st = statSync(path);
  if ((st.mode & 0o077) !== 0) out.push(`key file is readable or writable by group or others (mode ${(st.mode & 0o777).toString(8)}); run: chmod 600 <file>`);
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) out.push("key file is not owned by the current user");
  try {
    const d = statSync(dirname(path));
    if ((d.mode & 0o002) !== 0 && (d.mode & 0o1000) === 0) out.push("key file is in a world-writable folder without the sticky bit");
  } catch { /* folder unreadable: the file read itself will say */ }
  return out;
}

export interface LoadedKey { pem: string; kid: string; source: "file" | "env"; warnings: string[] }

/**
 * Load the receipt signing key from INGRESS_SIGNING_PRIVATE_KEY_FILE (preferred) or INGRESS_SIGNING_PRIVATE_KEY.
 * Returns undefined when neither is set. Throws KeyError on loose permissions (unless allowed), a key that is not
 * ECDSA P-256, or a kid that is not the keyring's active one.
 */
export function loadSigningKey(o: { env?: NodeJS.ProcessEnv; allowLoosePerms?: boolean; keyring?: Keyring } = {}): LoadedKey | undefined {
  const env = o.env ?? process.env;
  const allowLoose = o.allowLoosePerms ?? env.INGRESS_ALLOW_LOOSE_KEY_PERMS === "1";
  const warnings: string[] = [];
  let pem: string, source: LoadedKey["source"];
  const file = env.INGRESS_SIGNING_PRIVATE_KEY_FILE;
  const raw = env.INGRESS_SIGNING_PRIVATE_KEY;
  if (file) {
    if (!existsSync(file)) throw new KeyError("INGRESS_SIGNING_PRIVATE_KEY_FILE does not exist", "key.missing");
    const problems = keyFileProblems(file);
    if (problems.length) {
      if (!allowLoose) throw new KeyError(`refusing the signing key: ${problems.join("; ")}. Fix the permissions, or pass --allow-loose-key-perms (INGRESS_ALLOW_LOOSE_KEY_PERMS=1) to accept the risk.`, "key.loose_permissions");
      warnings.push(`signing key permissions are loose and were accepted on request: ${problems.join("; ")}`);
    }
    if (process.platform === "win32") warnings.push("Windows: the signing key file's permissions were not checked");
    pem = readFileSync(file, "utf8"); source = "file";
  } else if (raw) {
    // older configs pass a path in this variable; a PEM is taken as given, with a warning
    if (!raw.includes("BEGIN")) return loadSigningKey({ ...o, env: { ...env, INGRESS_SIGNING_PRIVATE_KEY: undefined, INGRESS_SIGNING_PRIVATE_KEY_FILE: raw } });
    pem = raw.replace(/\\n/g, "\n"); source = "env";
    warnings.push("the signing key came from the INGRESS_SIGNING_PRIVATE_KEY environment variable, which other processes and crash reports can see; prefer INGRESS_SIGNING_PRIVATE_KEY_FILE with a 0600 file");
  } else return undefined;
  let key: KeyObject;
  try { key = createPrivateKey(pem); } catch { throw new KeyError("the signing key could not be parsed as a PEM private key", "key.unparseable"); }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new KeyError("the signing key must be ECDSA P-256 (prime256v1)", "key.wrong_type");
  const kid = kidOf(createPublicKey(key));
  if (o.keyring?.active && o.keyring.active !== kid) throw new KeyError(`the signing key's kid ${kid} is not the keyring's active kid ${o.keyring.active}`, "key.not_active");
  if (o.keyring && keyStatus(o.keyring, kid, new Date()).status === "revoked") throw new KeyError(`the signing key's kid ${kid} is revoked in the keyring`, "key.revoked");
  return { pem, kid, source, warnings };
}

/** The fs calls the atomic writer uses; tests swap one out to simulate a failure. */
export interface AtomicWriteFs {
  openSync: typeof openSync; writeSync: typeof writeSync; fsyncSync: typeof fsyncSync; closeSync: typeof closeSync;
  renameSync: typeof renameSync; unlinkSync: typeof unlinkSync; chmodSync: typeof chmodSync;
}
const realFs: AtomicWriteFs = { openSync, writeSync, fsyncSync, closeSync, renameSync, unlinkSync, chmodSync };

/**
 * Write a private key file atomically: temp file in the same folder (0600, 'wx'), write, fsync, close, rename onto
 * `path`, fsync the folder where supported. On any error the temp file is unlinked and the error rethrown without
 * key bytes, so neither a partial target nor a stray temp file is left, and an existing target stays untouched.
 */
export function writePrivateKeyFile(path: string, data: string | Uint8Array, fsImpl: Partial<AtomicWriteFs> = {}): void {
  const f: AtomicWriteFs = { ...realFs, ...fsImpl };
  const dir = dirname(path);
  const tmp = join(dir, `.${basename(path)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  let fd: number | undefined;
  let created = false;
  try {
    fd = f.openSync(tmp, "wx", 0o600);
    created = true;
    if (process.platform !== "win32") f.chmodSync(tmp, 0o600); // the umask cannot loosen it, but be explicit
    let off = 0;
    while (off < buf.length) off += f.writeSync(fd, buf, off, buf.length - off);
    f.fsyncSync(fd);
    f.closeSync(fd); fd = undefined;
    f.renameSync(tmp, path);
    created = false;
  } catch (e) {
    if (fd !== undefined) { try { f.closeSync(fd); } catch { /* already failing */ } }
    if (created) { try { f.unlinkSync(tmp); } catch { /* best effort: nothing more we can do */ } }
    const code = (e as NodeJS.ErrnoException)?.code;
    throw new KeyError(`could not write the private key file${code ? ` (${code})` : ""}`, "key.write_failed");
  }
  // make the rename durable; folders cannot be opened or fsynced on some platforms (Windows), which is fine
  if (process.platform !== "win32") {
    let dfd: number | undefined;
    try { dfd = f.openSync(dir, "r"); f.fsyncSync(dfd); } catch { /* not supported here */ }
    finally { if (dfd !== undefined) { try { f.closeSync(dfd); } catch { /* ignore */ } } }
  }
}

export interface GeneratedKey { kid: string; fingerprint: string; created_at: string; private_path: string; public_path: string; keyring_path: string; private_key_pem?: string }

/** Write a new signing key pair (0600 private, public alongside) and add it to keyring.json as the active key. */
export function generateKeyFiles(o: { dir?: string; printPrivate?: boolean; now?: Date } = {}): GeneratedKey {
  const dir = o.dir ?? defaultKeyDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { chmodSync(dir, 0o700); } catch { /* not ours to change: the file mode still holds */ }
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const kid = kidOf(publicKey);
  const created_at = (o.now ?? new Date()).toISOString();
  const private_path = join(dir, `signing-${kid}.key`);
  const public_path = join(dir, `signing-${kid}.pub`);
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  writePrivateKeyFile(private_path, privatePem);
  writeFileSync(public_path, publicPem, { mode: 0o644 });
  const keyring_path = join(dir, "keyring.json");
  const ring: Keyring = existsSync(keyring_path) ? readKeyring(keyring_path) : { keys: [] };
  ring.keys.push({ kid, public_key_pem: publicPem, not_before: created_at, created_at });
  ring.active = kid;
  const tmp = `${keyring_path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(ring, null, 2) + "\n", { mode: 0o644 });
  renameSync(tmp, keyring_path);
  return { kid, fingerprint: fingerprintOf(publicKey), created_at, private_path, public_path, keyring_path, ...(o.printPrivate ? { private_key_pem: privatePem } : {}) };
}

export interface GeneratedApprovalKey { keyId: string; created_at: string; private_path: string; public_path: string; private_key_pem?: string }

/**
 * Write a new approval key pair: approval-<keyId>.key (0600, the person's) and approval-<keyId>.pub (the engine's,
 * INGRESS_APPROVAL_PUBLIC_KEY_FILE). The private key is returned only when asked for (printPrivate), so an agent
 * that runs `ingress approval-keygen` does not end up holding the key it must never have.
 */
export function generateApprovalKeyFiles(o: { dir?: string; printPrivate?: boolean; now?: Date } = {}): GeneratedApprovalKey {
  const dir = o.dir ?? defaultKeyDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { chmodSync(dir, 0o700); } catch { /* not ours to change: the file mode still holds */ }
  const k = generateApprovalKeys();
  const private_path = join(dir, `approval-${k.keyId}.key`);
  const public_path = join(dir, `approval-${k.keyId}.pub`);
  writePrivateKeyFile(private_path, k.privateKeyPem);
  writeFileSync(public_path, k.publicKeyPem, { mode: 0o644 });
  return { keyId: k.keyId, created_at: (o.now ?? new Date()).toISOString(), private_path, public_path, ...(o.printPrivate ? { private_key_pem: k.privateKeyPem } : {}) };
}

/** Read a keyring: { active, keys: [{ kid, public_key_pem, not_before, not_after, revoked }], revoked: [kid] }. */
export function readKeyring(path: string): Keyring {
  let o: any;
  try { o = JSON.parse(readFileSync(path, "utf8")); } catch { throw new KeyError("the keyring is not valid JSON", "keyring.invalid"); }
  if (!o || !Array.isArray(o.keys)) throw new KeyError("the keyring has no keys array", "keyring.invalid");
  const keys: KeyringEntry[] = [];
  for (const k of o.keys) {
    if (!k || typeof k.public_key_pem !== "string") continue;
    let pub: KeyObject;
    try { pub = createPublicKey(k.public_key_pem); } catch { throw new KeyError("a keyring entry's public key does not parse", "keyring.invalid"); }
    const kid = kidOf(pub);
    if (typeof k.kid === "string" && k.kid !== kid) throw new KeyError(`keyring entry kid ${k.kid} does not match its public key (${kid})`, "keyring.kid_mismatch");
    keys.push({ kid, public_key_pem: k.public_key_pem, not_before: k.not_before, not_after: k.not_after, revoked: k.revoked === true, created_at: k.created_at });
  }
  return { active: typeof o.active === "string" ? o.active : undefined, keys, revoked: Array.isArray(o.revoked) ? o.revoked.filter((x: unknown) => typeof x === "string") : [] };
}

export type KeyStatus = "valid" | "unknown_kid" | "revoked" | "not_yet_valid" | "expired";

export function keyStatus(ring: Keyring, kid: string | undefined, at: Date): { status: KeyStatus; entry?: KeyringEntry } {
  const entry = kid ? ring.keys.find((k) => k.kid === kid) : undefined;
  if (!entry) return { status: "unknown_kid" };
  if (entry.revoked || ring.revoked?.includes(entry.kid)) return { status: "revoked", entry };
  if (entry.not_before && at.getTime() < Date.parse(entry.not_before)) return { status: "not_yet_valid", entry };
  if (entry.not_after && at.getTime() > Date.parse(entry.not_after)) return { status: "expired", entry };
  return { status: "valid", entry };
}

export interface KeyringVerdict {
  digestOk: boolean;
  signatureOk: boolean;
  kid?: string;
  /** which key signed it and whether it was valid at issuedAt; legacy_key_verified for a kid-less receipt checked against --legacy-key */
  keyStatus: KeyStatus | "legacy_key_verified" | "no_kid" | "hmac";
  ok: boolean;
}

/** Verify an ECDSA receipt against a keyring (and, for receipts without a kid, only an explicit legacy key). */
export function verifyWithKeyring(r: TaintReceipt, ring: Keyring, o: { legacyKey?: string; hmacKey?: string } = {}): KeyringVerdict {
  if (r.signatureAlg === "hmac-sha256") {
    const v = IngressEngine.verifyReceipt(r, o.hmacKey);
    return { digestOk: v.digestOk, signatureOk: v.signatureOk === true, kid: r.keyId, keyStatus: "hmac", ok: v.digestOk && v.signatureOk === true };
  }
  if (!r.keyId) {
    if (!o.legacyKey) { const v = IngressEngine.verifyReceipt(r); return { digestOk: v.digestOk, signatureOk: false, keyStatus: "no_kid", ok: false }; }
    const v = IngressEngine.verifyReceipt(r, o.legacyKey);
    return { digestOk: v.digestOk, signatureOk: v.signatureOk === true, keyStatus: "legacy_key_verified", ok: v.digestOk && v.signatureOk === true };
  }
  const st = keyStatus(ring, r.keyId, new Date(r.issuedAt));
  const v = IngressEngine.verifyReceipt(r, st.entry?.public_key_pem);
  const sigOk = !!st.entry && v.signatureOk === true;
  return { digestOk: v.digestOk, signatureOk: sigOk, kid: r.keyId, keyStatus: st.status, ok: v.digestOk && sigOk && st.status === "valid" };
}
