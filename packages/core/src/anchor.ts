/**
 * Chain anchors: the tail of a receipt chain, written down somewhere else.
 *
 * Receipts are hash-chained (each names the digest of the one before), so an edited receipt, or one taken out of
 * the middle of a run, shows. Taking the newest receipts off the end does not: what is left is still a valid
 * chain. An anchor closes that gap only if it is kept where the machine being audited cannot change it.
 *
 *   exportAnchor(receipts)            the head of the chain: its digest, issue time, position and the run's first digest,
 *                                     signed with the receipt key when one is given
 *   verifyAnchor(anchor, key?)        the anchor's own digest and signature
 *   checkAgainstAnchor(receipts, a)   does this run still reach the anchored head? "contains" (the head is there, maybe
 *                                     with newer receipts after it), "shorter" (the run ends before the anchored head:
 *                                     receipts were removed from the end, or the log was cut), or "diverges" (the head is
 *                                     not in the run, and the run goes on past the anchor's time: rewritten or replaced)
 *
 * Nothing here touches the network. Where the anchor goes (a file on another machine, a printout, a message to
 * yourself) is the user's choice; `ingress anchor --anchor-cmd` hands it to a command the user names.
 *
 * Limits: an anchor proves the run reached at least that head when the anchor was made. Receipts issued after the
 * newest anchor you kept can still be removed without a trace. An anchor signed with a key that lives on the same
 * machine proves who made it only as far as that key is safe.
 */

import { createHash, createHmac, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { ENGINE_VERSION, type TaintReceipt } from "./types.js";

export const ANCHOR_FORMAT = "acepaste-ingress-anchor/1";

export interface ChainAnchor {
  format: typeof ANCHOR_FORMAT;
  /** when the anchor was made */
  createdAt: string;
  engineVersion: string;
  /** receipts in the run the anchor was made from */
  count: number;
  /** digest of the newest receipt (the head) */
  headDigest: string;
  /** issuedAt of the head receipt */
  headIssuedAt: string;
  /** digest of the first receipt in the run, so a check knows whether it is looking at the same run */
  firstDigest: string;
  /** optional words the user gave ("weekly anchor, kept on the backup drive") */
  note?: string;
  signatureAlg?: "ecdsa-p256-sha256" | "hmac-sha256";
  keyId?: string;
  /** sha256 of the canonical JSON of every field above */
  digest: string;
  signature?: string;
}

export interface AnchorCheck {
  /** contains: the anchored head is in the run. shorter: the run ends before it. diverges: it is not in the run, and the run goes past it */
  status: "contains" | "shorter" | "diverges" | "empty";
  ok: boolean;
  /** position of the anchored head in the run, when found */
  headIndex: number | null;
  /** receipts after the anchored head (newer than the anchor) */
  newer: number;
  problems: string[];
}

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const keyIdOfPublic = (pem: string) => createHash("sha256").update(createPublicKey(pem).export({ type: "spki", format: "der" })).digest("hex").slice(0, 16);
/** the same name for an HMAC key that receipts carry (engine.ts): a digest that does not reveal the secret */
const hmacKeyId = (secret: string) => createHash("sha256").update("acepaste-receipt-key:" + createHash("sha256").update(secret).digest("hex")).digest("hex").slice(0, 16);

/**
 * The anchor for a run of receipts in issue order (the newest last). With `signingPrivateKey` (ECDSA P-256 PEM) the
 * anchor is signed so anyone with the public key can check it; with `signingKey` (HMAC secret) only a holder of the
 * secret can. Throws on an empty run: there is no head to anchor.
 */
export function exportAnchor(receipts: readonly TaintReceipt[], o: { signingPrivateKey?: string; signingKey?: string; note?: string; now?: Date } = {}): ChainAnchor {
  if (!receipts.length) throw new Error("no receipts: there is no chain head to anchor");
  const head = receipts[receipts.length - 1];
  let signatureAlg: ChainAnchor["signatureAlg"];
  let keyId: string | undefined;
  let ecdsa: ReturnType<typeof createPrivateKey> | undefined;
  if (o.signingPrivateKey) {
    ecdsa = createPrivateKey(o.signingPrivateKey);
    if (ecdsa.asymmetricKeyType !== "ec" || ecdsa.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("the anchor signing key must be an ECDSA P-256 (prime256v1) key");
    signatureAlg = "ecdsa-p256-sha256";
    keyId = keyIdOfPublic(createPublicKey(ecdsa).export({ type: "spki", format: "pem" }).toString());
  } else if (o.signingKey) {
    signatureAlg = "hmac-sha256";
    keyId = hmacKeyId(o.signingKey);
  }
  const body: Omit<ChainAnchor, "digest" | "signature"> = {
    format: ANCHOR_FORMAT,
    createdAt: (o.now ?? new Date()).toISOString(),
    engineVersion: ENGINE_VERSION,
    count: receipts.length,
    headDigest: head.digest,
    headIssuedAt: head.issuedAt,
    firstDigest: receipts[0].digest,
    ...(o.note ? { note: o.note.slice(0, 500) } : {}),
    ...(signatureAlg ? { signatureAlg, keyId } : {}),
  };
  const canonical = JSON.stringify(body);
  const out: ChainAnchor = { ...body, digest: sha256(canonical) };
  if (ecdsa) out.signature = cryptoSign("sha256", Buffer.from(canonical, "utf8"), { key: ecdsa, dsaEncoding: "ieee-p1363" }).toString("base64url");
  else if (o.signingKey) out.signature = createHmac("sha256", o.signingKey).update(canonical).digest("hex");
  return out;
}

/**
 * The anchor's own digest and, when a key is given, its signature: a PEM public key for ECDSA anchors, the shared
 * secret for HMAC ones. signatureOk is null when no key was given or the anchor is unsigned.
 */
export function verifyAnchor(anchor: ChainAnchor, key?: string): { digestOk: boolean; signatureOk: boolean | null; formatOk: boolean; keyId?: string } {
  const { digest, signature, ...body } = anchor;
  const canonical = JSON.stringify(body);
  const digestOk = sha256(canonical) === digest;
  const formatOk = anchor.format === ANCHOR_FORMAT && Number.isInteger(anchor.count) && anchor.count > 0 && typeof anchor.headDigest === "string" && typeof anchor.firstDigest === "string";
  let signatureOk: boolean | null = null;
  if (key && signature) {
    if (anchor.signatureAlg === "ecdsa-p256-sha256") {
      try {
        signatureOk = (!anchor.keyId || keyIdOfPublic(key) === anchor.keyId) &&
          cryptoVerify("sha256", Buffer.from(canonical, "utf8"), { key: createPublicKey(key), dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"));
      } catch { signatureOk = false; }
    } else if (anchor.signatureAlg === "hmac-sha256") {
      signatureOk = createHmac("sha256", key).update(canonical).digest("hex") === signature;
    } else signatureOk = false;
  } else if (key && !signature) signatureOk = false;
  return { digestOk, signatureOk, formatOk, keyId: anchor.keyId };
}

/**
 * Does this run (receipts in issue order) still reach the anchored head?
 *
 * The head is looked up by digest, not by position, so a log whose oldest receipts were pruned by retention still
 * matches. When the run starts with the same receipt as the anchor's run, the head must also sit at the same position.
 * When the head is missing: if the run's newest receipt was issued before the anchored head, the run is "shorter"
 * (its end was removed or cut off); otherwise it "diverges" (the run was rewritten, replaced, or is another run).
 */
export function checkAgainstAnchor(receipts: readonly TaintReceipt[], anchor: ChainAnchor): AnchorCheck {
  const problems: string[] = [];
  if (!receipts.length) return { status: "empty", ok: false, headIndex: null, newer: 0, problems: [`the run is empty; the anchor names ${anchor.count} receipt(s) ending at ${anchor.headDigest.slice(0, 16)}`] };
  const idx = receipts.findIndex((r) => r.digest === anchor.headDigest);
  const sameStart = receipts[0].digest === anchor.firstDigest;
  if (idx >= 0) {
    if (sameStart && idx !== anchor.count - 1) {
      problems.push(`the anchored head is receipt ${idx}, but the anchor recorded it as receipt ${anchor.count - 1} of the same run: receipts before it were added or removed`);
      return { status: "diverges", ok: false, headIndex: idx, newer: receipts.length - 1 - idx, problems };
    }
    return { status: "contains", ok: true, headIndex: idx, newer: receipts.length - 1 - idx, problems };
  }
  const last = receipts[receipts.length - 1];
  const lastAt = Date.parse(last.issuedAt), headAt = Date.parse(anchor.headIssuedAt);
  const shorter = (sameStart && receipts.length < anchor.count) || (Number.isFinite(lastAt) && Number.isFinite(headAt) && lastAt < headAt);
  if (shorter) {
    problems.push(`the run ends before the anchored head (${anchor.headDigest.slice(0, 16)}, issued ${anchor.headIssuedAt}): ${sameStart ? `${anchor.count - receipts.length} receipt(s) or more` : "receipts"} were removed from the end, or this is an older copy of the log`);
    return { status: "shorter", ok: false, headIndex: null, newer: 0, problems };
  }
  problems.push(`the anchored head (${anchor.headDigest.slice(0, 16)}, issued ${anchor.headIssuedAt}) is not in this run, and the run continues past it: the chain was rewritten or replaced, or this is a different run`);
  return { status: "diverges", ok: false, headIndex: null, newer: 0, problems };
}
