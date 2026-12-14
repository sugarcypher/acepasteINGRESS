// 0.12.0: signing key storage, load-time checks, keyring verification
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { spawnSync } from "node:child_process";
import { createPublicKey, generateKeyPairSync, createHash, createPrivateKey, sign } from "node:crypto";
import { fileURLToPath } from "node:url";
import { IngressEngine, generateKeyFiles, generateApprovalKeyFiles, signApproval, verifyApproval, MemoryApprovalLedger, loadSigningKey, readKeyring, verifyWithKeyring, keyFileProblems, KeyError, writePrivateKeyFile, type Keyring } from "../src/index.js";

const posix = process.platform !== "win32";
const tmp = () => mkdtempSync(join(tmpdir(), "ingress-keys-"));
const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");

test("keygen writes a 0600 private key, a public key and a keyring, and returns no private key unless asked", () => {
  const dir = join(tmp(), "keys");
  const k = generateKeyFiles({ dir });
  assert.match(k.kid, /^[0-9a-f]{16}$/);
  assert.equal(k.private_key_pem, undefined);
  if (posix) {
    assert.equal(statSync(k.private_path).mode & 0o777, 0o600);
    assert.equal(statSync(dir).mode & 0o777, 0o700);
  }
  const ring = readKeyring(k.keyring_path);
  assert.equal(ring.active, k.kid);
  assert.equal(ring.keys[0].kid, k.kid);
  // the 0.11.1 kid format: first 16 hex of sha256 over the SPKI DER
  const pub = readFileSync(k.public_path, "utf8");
  assert.equal(ring.keys[0].kid, IngressEngine.keyIdOf(createPublicKey(pub)));
  const printed = generateKeyFiles({ dir, printPrivate: true });
  assert.match(printed.private_key_pem ?? "", /BEGIN PRIVATE KEY/);
  assert.equal(readKeyring(k.keyring_path).active, printed.kid);
});

test("`ingress --keygen` prints kid, fingerprint and paths, never the private key without --print-private", () => {
  const dir = join(tmp(), "k");
  const r = spawnSync(process.execPath, [cli, "--keygen", `--key-dir=${dir}`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /kid\s+[0-9a-f]{16}/);
  assert.match(r.stdout, /fingerprint\s+sha256:[0-9a-f]{64}/);
  assert.ok(!r.stdout.includes("PRIVATE KEY"));
  const p = spawnSync(process.execPath, [cli, "--keygen", `--key-dir=${dir}`, "--print-private"], { encoding: "utf8" });
  assert.match(p.stdout, /BEGIN PRIVATE KEY/);
});

test("`--help` or `-h` beside a key command prints usage and writes no key", () => {
  const dir = join(tmp(), "k");
  for (const argv of [["--keygen", "--help"], ["--help", "--keygen"], ["--keygen", "-h"], ["approval-keygen", "--help"], ["approval-keygen", "-h"]]) {
    const r = spawnSync(process.execPath, [cli, ...argv, `--key-dir=${dir}`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^usage: ingress /);
    assert.throws(() => readdirSync(dir), `${argv.join(" ")} wrote ${dir}`);
  }
});

test("a group- or world-readable key file is refused unless loose permissions are allowed explicitly", { skip: !posix }, () => {
  const k = generateKeyFiles({ dir: join(tmp(), "keys") });
  assert.deepEqual(keyFileProblems(k.private_path), []);
  assert.equal(loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: k.private_path } })?.kid, k.kid);
  chmodSync(k.private_path, 0o644);
  assert.throws(() => loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: k.private_path } }), (e: unknown) => e instanceof KeyError && e.code === "key.loose_permissions" && !e.message.includes("PRIVATE KEY"));
  const loose = loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: k.private_path, INGRESS_ALLOW_LOOSE_KEY_PERMS: "1" } });
  assert.ok(loose?.warnings.some((w) => /loose/.test(w)));
  // the CLI refuses to start on it, and says how to fix it, without echoing the key
  const r = spawnSync(process.execPath, [cli, "--text"], { input: "hello", encoding: "utf8", env: { ...process.env, INGRESS_SIGNING_PRIVATE_KEY_FILE: k.private_path, INGRESS_ALLOW_LOOSE_KEY_PERMS: "" } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /chmod 600/);
  assert.ok(!r.stderr.includes("BEGIN"));
});

test("a raw environment key works and warns; a non-P-256 key, an unparseable key and a non-active kid are refused", () => {
  const k = generateKeyFiles({ dir: join(tmp(), "keys"), printPrivate: true });
  const env = loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY: k.private_key_pem } });
  assert.equal(env?.source, "env");
  assert.ok(env?.warnings.some((w) => /environment variable/.test(w)));
  const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  assert.throws(() => loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY: rsa } }), (e: unknown) => e instanceof KeyError && e.code === "key.wrong_type");
  assert.throws(() => loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----" } }), (e: unknown) => e instanceof KeyError && e.code === "key.unparseable" && !e.message.includes("nope"));
  const other = generateKeyFiles({ dir: join(tmp(), "keys") });
  const ring = readKeyring(other.keyring_path);
  assert.throws(() => loadSigningKey({ env: { INGRESS_SIGNING_PRIVATE_KEY: k.private_key_pem }, keyring: ring }), (e: unknown) => e instanceof KeyError && e.code === "key.not_active");
});

test("keyring verification: valid, unknown, revoked, not yet valid, expired; kid-less receipts only with an explicit legacy key", async () => {
  const dir = join(tmp(), "keys");
  const a = generateKeyFiles({ dir, printPrivate: true });
  const e = new IngressEngine({ cloakingCheck: false, sandbox: "off", signingPrivateKey: a.private_key_pem }, { log: () => {} });
  const r = (await e.scan("hello there")).receipt;
  const ring = readKeyring(a.keyring_path);
  assert.deepEqual(verifyWithKeyring(r, ring), { digestOk: true, signatureOk: true, kid: a.kid, keyStatus: "valid", ok: true });
  assert.equal(verifyWithKeyring(r, { keys: [] }).keyStatus, "unknown_kid");
  assert.equal(verifyWithKeyring(r, { ...ring, revoked: [a.kid] }).keyStatus, "revoked");
  assert.equal(verifyWithKeyring(r, { keys: [{ ...ring.keys[0], revoked: true }] }).ok, false);
  const later: Keyring = { keys: [{ ...ring.keys[0], not_before: new Date(Date.now() + 86400_000).toISOString() }] };
  assert.equal(verifyWithKeyring(r, later).keyStatus, "not_yet_valid");
  const earlier: Keyring = { keys: [{ ...ring.keys[0], not_before: "2020-01-01T00:00:00Z", not_after: "2021-01-01T00:00:00Z" }] };
  assert.equal(verifyWithKeyring(r, earlier).keyStatus, "expired");
  // a receipt with no kid: rejected against a keyring, verified only with an explicit legacy key
  const { keyId: _k, signature: _s, digest: _d, ...body } = r;
  const noKid = IngressEngine.verifyReceipt(r).digestOk ? (() => {
    const canonical = JSON.stringify(body);
    return { ...body, digest: createHash("sha256").update(canonical).digest("hex"), signature: sign("sha256", Buffer.from(canonical), { key: createPrivateKey(a.private_key_pem!), dsaEncoding: "ieee-p1363" }).toString("base64url") };
  })() : r;
  assert.equal(verifyWithKeyring(noKid as typeof r, ring).keyStatus, "no_kid");
  assert.equal(verifyWithKeyring(noKid as typeof r, ring).ok, false);
  const legacy = verifyWithKeyring(noKid as typeof r, ring, { legacyKey: readFileSync(a.public_path, "utf8") });
  assert.equal(legacy.keyStatus, "legacy_key_verified"); assert.equal(legacy.ok, true);
  // the CLI reports the same, and fails on a revoked key
  const rf = join(tmp(), "r.json"); writeFileSync(rf, JSON.stringify(r));
  const ok = spawnSync(process.execPath, [cli, "--verify", `--keyring=${a.keyring_path}`], { input: JSON.stringify(r), encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr); assert.match(ok.stdout, /"keyStatus": "valid"/);
  const revokedRing = join(tmp(), "ring.json"); writeFileSync(revokedRing, JSON.stringify({ ...ring, revoked: [a.kid] }));
  const bad = spawnSync(process.execPath, [cli, "--verify-chain", `--keyring=${revokedRing}`, "--json"], { input: JSON.stringify(r) + "\n", encoding: "utf8" });
  assert.equal(bad.status, 1); assert.match(bad.stdout, /revoked/);
});

test("a keyring entry whose kid does not match its public key is refused", () => {
  const a = generateKeyFiles({ dir: join(tmp(), "keys") });
  const ring = JSON.parse(readFileSync(a.keyring_path, "utf8"));
  ring.keys[0].kid = "0000000000000000";
  const f = join(tmp(), "bad.json"); writeFileSync(f, JSON.stringify(ring));
  assert.throws(() => readKeyring(f), (e: unknown) => e instanceof KeyError && e.code === "keyring.kid_mismatch");
});

// 0.12.2: the private key file is written atomically (temp file, fsync, rename)
test("writePrivateKeyFile: success sets 0600 and leaves no temp files", () => {
  const dir = tmp();
  const p = join(dir, "signing-test.key");
  writePrivateKeyFile(p, "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n");
  assert.equal(readFileSync(p, "utf8"), "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n");
  if (posix) assert.equal(statSync(p).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ["signing-test.key"]);
  // generateKeyFiles uses it: 0600 key, no leftover temp files in the key folder
  const kdir = join(tmp(), "keys");
  const k = generateKeyFiles({ dir: kdir });
  if (posix) assert.equal(statSync(k.private_path).mode & 0o777, 0o600);
  assert.ok(!readdirSync(kdir).some((f) => f.endsWith(".tmp")), readdirSync(kdir).join(","));
});

test("writePrivateKeyFile: a simulated write failure leaves neither the target nor a temp file, and never echoes the key", () => {
  const dir = tmp();
  const p = join(dir, "signing-fail.key");
  const secret = "-----BEGIN PRIVATE KEY-----\nSECRETBYTES\n-----END PRIVATE KEY-----\n";
  const failWrite = { writeSync: (() => { throw Object.assign(new Error("disk full SECRETBYTES"), { code: "ENOSPC" }); }) as any };
  assert.throws(() => writePrivateKeyFile(p, secret, failWrite), (e: unknown) => e instanceof KeyError && e.code === "key.write_failed" && /ENOSPC/.test(e.message) && !e.message.includes("SECRETBYTES") && !e.message.includes("BEGIN"));
  assert.deepEqual(readdirSync(dir), []);
  // a failure at fsync or at rename cleans up the same way
  for (const bad of [{ fsyncSync: (() => { throw new Error("EIO"); }) as any }, { renameSync: (() => { throw new Error("EXDEV"); }) as any }]) {
    assert.throws(() => writePrivateKeyFile(p, secret, bad), KeyError);
    assert.deepEqual(readdirSync(dir), []);
  }
});

test("writePrivateKeyFile: an existing target is not truncated or changed when the write fails", () => {
  const dir = tmp();
  const p = join(dir, "signing-existing.key");
  writePrivateKeyFile(p, "OLD KEY CONTENT\n");
  const failWrite = { writeSync: ((_fd: number, _b: Uint8Array, _o: number, _l: number) => { throw Object.assign(new Error("short"), { code: "EIO" }); }) as any };
  assert.throws(() => writePrivateKeyFile(p, "NEW KEY CONTENT THAT IS LONGER\n", failWrite), KeyError);
  assert.equal(readFileSync(p, "utf8"), "OLD KEY CONTENT\n");
  if (posix) assert.equal(statSync(p).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ["signing-existing.key"]);
  // and a failure after a partial write (some bytes written, then an error) also leaves the old file intact
  let n = 0;
  const partial = { writeSync: ((fd: number, b: Uint8Array, o: number) => { if (n++ === 0) return writeSync(fd, b, o, 3); throw Object.assign(new Error("gone"), { code: "EIO" }); }) as any };
  assert.throws(() => writePrivateKeyFile(p, "NEW KEY CONTENT THAT IS LONGER\n", partial), KeyError);
  assert.equal(readFileSync(p, "utf8"), "OLD KEY CONTENT\n");
  assert.deepEqual(readdirSync(dir), ["signing-existing.key"]);
});

test("approval keygen writes a 0600 private key and a public key, and returns no private key unless asked", () => {
  const dir = join(tmp(), "keys");
  const k = generateApprovalKeyFiles({ dir });
  assert.match(k.keyId, /^[0-9a-f]{16}$/);
  assert.equal(k.private_key_pem, undefined);
  assert.equal(k.private_path, join(dir, `approval-${k.keyId}.key`));
  if (posix) assert.equal(statSync(k.private_path).mode & 0o777, 0o600);
  assert.match(readFileSync(k.private_path, "utf8"), /BEGIN PRIVATE KEY/);
  assert.match(readFileSync(k.public_path, "utf8"), /BEGIN PUBLIC KEY/);
  // the files work: a record signed with the private file verifies against the public file
  const scope = { rawDigest: "d".repeat(64), url: "https://example.test/" };
  const a = signApproval({ approver: "t", reason: "testing the key files", scope }, readFileSync(k.private_path, "utf8"));
  const v = verifyApproval(a, { approvalPublicKey: readFileSync(k.public_path, "utf8") }, scope, new MemoryApprovalLedger());
  assert.equal(v.ok, true, JSON.stringify(v));
  assert.match(generateApprovalKeyFiles({ dir, printPrivate: true }).private_key_pem ?? "", /BEGIN PRIVATE KEY/);
});

test("`ingress approval-keygen` prints keyId and paths, never the private key without --print-private", () => {
  const dir = join(tmp(), "k");
  const r = spawnSync(process.execPath, [cli, "approval-keygen", `--key-dir=${dir}`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /keyId\s+[0-9a-f]{16}/);
  assert.ok(!r.stdout.includes("PRIVATE KEY"), "no private key on stdout");
  assert.ok(!r.stdout.includes("BEGIN"), "no PEM at all on stdout");
  const keyFiles = readdirSync(dir).filter((f) => /^approval-[0-9a-f]{16}\.key$/.test(f));
  assert.equal(keyFiles.length, 1);
  if (posix) assert.equal(statSync(join(dir, keyFiles[0])).mode & 0o777, 0o600);
  const j = spawnSync(process.execPath, [cli, "approval-keygen", `--key-dir=${dir}`, "--json"], { encoding: "utf8" });
  assert.equal(JSON.parse(j.stdout).private_key_pem, undefined);
  const p = spawnSync(process.execPath, [cli, "approval-keygen", `--key-dir=${dir}`, "--print-private"], { encoding: "utf8" });
  assert.match(p.stdout, /BEGIN PRIVATE KEY/);
});
