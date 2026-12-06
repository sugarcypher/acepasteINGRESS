#!/usr/bin/env node
/**
 * Sign an Ingress Pro Rules bundle offline (DRAFT).
 *
 *   node tools/pro-rules/sign.mjs --keygen [--out dir]
 *       writes pro-rules-signing.key (PKCS#8, mode 600: keep it offline, never commit it) and pro-rules-signing.pub.
 *       Paste the .pub contents into packages/core/src/pro-rules-keys.ts.
 *
 *   node tools/pro-rules/sign.mjs <bundle.json> [--out signed.json]
 *       private key from PRO_RULES_SIGNING_KEY (PEM text) or PRO_RULES_SIGNING_KEY_FILE (path).
 *       Checks the bundle's shape and that every rule compiles, then writes the signed feed.
 *
 * Format (matches packages/core/src/pro-rules.ts): { format, alg: "ecdsa-p256-sha256", key_id, payload, signature }
 * where payload is base64url(UTF-8 JSON of the bundle) and signature is ECDSA P-256/SHA-256 over those bytes,
 * IEEE P1363 encoded, base64url. key_id is the first 16 hex of sha256(SPKI DER), as for receipts.
 * Nothing secret is printed.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const keyIdOf = (pub) => createHash("sha256").update(pub.export({ type: "spki", format: "der" })).digest("hex").slice(0, 16);

if (args.includes("--keygen")) {
  const dir = opt("--out") ?? ".";
  mkdirSync(dir, { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  writeFileSync(join(dir, "pro-rules-signing.key"), privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
  writeFileSync(join(dir, "pro-rules-signing.pub"), publicKey.export({ type: "spki", format: "pem" }));
  console.log(`wrote ${join(dir, "pro-rules-signing.key")} (secret) and ${join(dir, "pro-rules-signing.pub")}; key_id ${keyIdOf(publicKey)}`);
  process.exit(0);
}

const input = args.find((a) => !a.startsWith("--") && a !== opt("--out"));
if (!input) { console.error("usage: sign.mjs <bundle.json> [--out signed.json] | --keygen [--out dir]"); process.exit(2); }
const pem = process.env.PRO_RULES_SIGNING_KEY || (process.env.PRO_RULES_SIGNING_KEY_FILE && readFileSync(process.env.PRO_RULES_SIGNING_KEY_FILE, "utf8"));
if (!pem) { console.error("set PRO_RULES_SIGNING_KEY or PRO_RULES_SIGNING_KEY_FILE"); process.exit(2); }
const key = createPrivateKey(pem);
if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") { console.error("signing key must be ECDSA P-256"); process.exit(2); }

const bundle = JSON.parse(readFileSync(input, "utf8"));
const problems = [];
if (!Number.isSafeInteger(bundle.feed_version) || bundle.feed_version < 1) problems.push("feed_version must be a positive integer, higher than the last published one");
if (typeof bundle.policy_version !== "string" || !bundle.policy_version) problems.push("policy_version missing");
if (!bundle.issued_at || !Number.isFinite(Date.parse(bundle.issued_at))) problems.push("issued_at missing");
if (!Array.isArray(bundle.rules)) problems.push("rules must be an array");
const ids = new Set();
for (const r of bundle.rules ?? []) {
  const where = `rule ${r?.id ?? "?"}`;
  if (!/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(r?.id ?? "")) problems.push(`${where}: bad id`);
  if (ids.has(r.id)) problems.push(`${where}: duplicate id`); ids.add(r.id);
  if (!["visible", "hidden", "any", "decoded", "raw"].includes(r.scope)) problems.push(`${where}: bad scope`);
  for (const k of ["confidence", "severity"]) if (!(r[k] >= 0 && r[k] <= 1)) problems.push(`${where}: ${k} must be in [0,1]`);
  if ((r.regex === undefined) === (r.any === undefined)) problems.push(`${where}: needs exactly one of regex or any`);
  if (r.regex !== undefined) { if (!/^[imsu]*$/.test(r.flags ?? "i")) problems.push(`${where}: flags may only be i, m, s, u`); try { new RegExp(r.regex, r.flags ?? "i"); } catch (e) { problems.push(`${where}: ${e.message}`); } }
}
if (problems.length) { console.error(problems.join("\n")); process.exit(1); }

const bytes = Buffer.from(JSON.stringify(bundle), "utf8");
const pub = createPublicKey(key);
const signature = sign("sha256", bytes, { key, dsaEncoding: "ieee-p1363" });
if (!verify("sha256", bytes, { key: pub, dsaEncoding: "ieee-p1363" }, signature)) { console.error("self-check failed"); process.exit(1); }
const out = JSON.stringify({ format: "acepaste-ingress-pro-rules/1", alg: "ecdsa-p256-sha256", key_id: keyIdOf(pub), payload: bytes.toString("base64url"), signature: signature.toString("base64url") });
const dest = opt("--out");
if (dest) { writeFileSync(dest, out + "\n"); console.log(`signed feed ${bundle.feed_version} (${bundle.rules.length} rules, key_id ${keyIdOf(pub)}) -> ${dest}`); }
else process.stdout.write(out + "\n");
