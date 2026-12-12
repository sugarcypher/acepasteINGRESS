// Download one npm release, check it is the published original, and list its files with their SHA-256.
//
// Checks, in order, and refuses the release when one fails:
//   1. the tarball's sha512 equals the registry's `dist.integrity`;
//   2. where the registry signed the release (`dist.signatures`), the ECDSA P-256 signature over
//      `<name>@<version>:<integrity>` verifies with the registry's published key of that keyid
//      (https://registry.npmjs.org/-/npm/v1/keys). A release without a signature is reported as
//      "integrity only", never as signed.
// No dependencies beyond Node (gzip via zlib, a small tar reader). Network: registry.npmjs.org only.

import { createHash, createPublicKey, verify } from "node:crypto";
import { gunzipSync } from "node:zlib";

const REGISTRY = "https://registry.npmjs.org";
const UA = "acepaste-ingress-fingerprints (tools/fingerprints)";

let keysCache;
async function registryKeys() {
  if (!keysCache) {
    const r = await fetch(`${REGISTRY}/-/npm/v1/keys`, { headers: { "user-agent": UA } });
    if (!r.ok) throw new Error(`registry keys: HTTP ${r.status}`);
    keysCache = (await r.json()).keys ?? [];
  }
  return keysCache;
}

/** the files of a tar archive (ustar, with pax and GNU long names) */
export function untar(buf) {
  const files = [];
  let off = 0, longName, paxPath;
  const str = (b) => b.toString("utf8").replace(/\0.*$/s, "");
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    let name = str(h.subarray(0, 100));
    const prefix = str(h.subarray(345, 500));
    if (prefix && h.subarray(257, 262).toString() === "ustar") name = `${prefix}/${name}`;
    const size = parseInt(str(h.subarray(124, 136)).trim() || "0", 8);
    const type = String.fromCharCode(h[156] || 48);
    const body = buf.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") { longName = str(body); continue; }
    if (type === "x") { const m = body.toString("utf8").match(/\d+ path=([^\n]*)\n/); paxPath = m?.[1]; continue; }
    if (type === "g") continue;
    if (paxPath) { name = paxPath; paxPath = undefined; }
    if (longName) { name = longName; longName = undefined; }
    if (type === "0" || type === "\0" || type === "7") files.push({ path: name.replace(/^[^/]+\//, ""), bytes: Buffer.from(body) });
  }
  return files;
}

const sha = (alg, b) => createHash(alg).update(b).digest();

/**
 * @returns {Promise<{ name, version, integrity, signed: boolean, verification: "npm-signature" | "integrity", tarball, files: Array<{ path, bytes, sha256 }> }>}
 */
export async function fetchRelease(name, version) {
  const r = await fetch(`${REGISTRY}/${name.replace("/", "%2F")}/${encodeURIComponent(version)}`, { headers: { "user-agent": UA } });
  if (!r.ok) throw new Error(`${name}@${version}: HTTP ${r.status}`);
  const doc = await r.json();
  const { integrity, tarball, signatures } = doc.dist ?? {};
  if (!integrity?.startsWith("sha512-")) throw new Error(`${name}@${version}: no sha512 integrity in the registry`);
  const t = await fetch(tarball, { headers: { "user-agent": UA } });
  if (!t.ok) throw new Error(`${name}@${version}: tarball HTTP ${t.status}`);
  const tgz = Buffer.from(await t.arrayBuffer());
  if (`sha512-${sha("sha512", tgz).toString("base64")}` !== integrity) throw new Error(`${name}@${version}: tarball does not match the registry's integrity`);
  let signed = false;
  if (signatures?.length) {
    const keys = await registryKeys();
    for (const s of signatures) {
      const k = keys.find((x) => x.keyid === s.keyid);
      if (!k) continue;
      const pub = createPublicKey({ key: Buffer.from(k.key, "base64"), format: "der", type: "spki" });
      if (verify("sha256", Buffer.from(`${doc.name}@${doc.version}:${integrity}`), pub, Buffer.from(s.sig, "base64"))) { signed = true; break; }
    }
    if (!signed) throw new Error(`${name}@${version}: the registry signature does not verify`);
  }
  const files = untar(gunzipSync(tgz)).map((f) => ({ ...f, sha256: sha("sha256", f.bytes).toString("hex") }));
  return { name: doc.name, version: doc.version, integrity, signed, verification: signed ? "npm-signature" : "integrity", tarball, files };
}

/**
 * The hashes a scanner may see for one file: its bytes, and, when they differ, the bytes of its text as Node
 * decodes it (a leading byte-order mark dropped, invalid UTF-8 replaced). Both name the same published file.
 */
export function hashAliases(bytes) {
  const exact = sha("sha256", bytes).toString("hex");
  const asText = sha("sha256", Buffer.from(new TextDecoder("utf-8").decode(bytes), "utf8")).toString("hex");
  return asText === exact ? [exact] : [exact, asText];
}
