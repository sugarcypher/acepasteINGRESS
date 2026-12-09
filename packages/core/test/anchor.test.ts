// Chain anchors (anchor.ts): removing the newest receipts shows only against an anchor kept elsewhere.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { IngressEngine, exportAnchor, verifyAnchor, checkAgainstAnchor, ANCHOR_FORMAT, type TaintReceipt, type ChainAnchor } from "../src/index.js";

const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off" as const, fetchStylesheets: false };
const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");

async function run(n: number, extra: Record<string, unknown> = {}): Promise<TaintReceipt[]> {
  const e = new IngressEngine({ ...base, ...extra }, { log: () => {} });
  const out: TaintReceipt[] = [];
  for (let i = 0; i < n; i++) out.push((await e.scan(`ordinary note number ${i} about watering the garden on Tuesday`)).receipt);
  return out;
}

test("without an anchor, a run with its newest receipts removed still verifies (the gap the anchor closes)", async () => {
  const rs = await run(5);
  assert.ok(IngressEngine.verifyChain(rs).ok);
  assert.ok(IngressEngine.verifyChain(rs.slice(0, 3)).ok);
});

test("an anchor of the full run: the same run contains it; a shortened run is reported shorter", async () => {
  const rs = await run(5);
  const a = exportAnchor(rs, { now: new Date("2026-12-09T12:00:00Z") });
  assert.equal(a.format, ANCHOR_FORMAT);
  assert.equal(a.count, 5);
  assert.equal(a.headDigest, rs[4].digest);
  assert.equal(a.firstDigest, rs[0].digest);
  assert.equal(a.signature, undefined);
  const same = checkAgainstAnchor(rs, a);
  assert.deepEqual([same.status, same.ok, same.headIndex, same.newer], ["contains", true, 4, 0]);
  const cut = checkAgainstAnchor(rs.slice(0, 3), a);
  assert.equal(cut.status, "shorter"); assert.equal(cut.ok, false);
  assert.match(cut.problems[0], /removed from the end/);
  const v = IngressEngine.verifyChain(rs.slice(0, 3), undefined, { anchor: a });
  assert.equal(v.ok, false);
  assert.equal(v.anchor?.status, "shorter");
  assert.ok(v.problems.some((p) => p.startsWith("anchor:")));
});

test("receipts issued after the anchor are counted as newer and do not fail the check", async () => {
  const e = new IngressEngine(base, { log: () => {} });
  const rs: TaintReceipt[] = [];
  for (let i = 0; i < 3; i++) rs.push((await e.scan(`first batch ${i}`)).receipt);
  const a = exportAnchor(rs);
  for (let i = 0; i < 2; i++) rs.push((await e.scan(`second batch ${i}`)).receipt);
  const c = checkAgainstAnchor(rs, a);
  assert.deepEqual([c.status, c.ok, c.headIndex, c.newer], ["contains", true, 2, 2]);
  assert.ok(IngressEngine.verifyChain(rs, undefined, { anchor: a }).ok);
});

test("a rewritten run (head replaced, chain re-linked) diverges from the anchor", async () => {
  const rs = await run(4);
  const a = exportAnchor(rs);
  // the attacker deletes the last receipt and issues a fresh one after it, so the run is just as long and later
  const e = new IngressEngine(base, { log: () => {} });
  const other = (await e.scan("something else entirely, scanned later")).receipt;
  const forged = [...rs.slice(0, 3), { ...other, issuedAt: new Date(Date.parse(rs[3].issuedAt) + 1000).toISOString() } as TaintReceipt];
  const c = checkAgainstAnchor(forged, a);
  assert.equal(c.status, "diverges"); assert.equal(c.ok, false);
});

test("head found at a different position in the same run (receipts inserted before it) diverges", async () => {
  const rs = await run(4);
  const a = exportAnchor(rs);
  const extra = (await run(1))[0];
  const c = checkAgainstAnchor([rs[0], extra, ...rs.slice(1)], a);
  assert.equal(c.status, "diverges");
  assert.match(c.problems[0], /added or removed/);
});

test("retention pruning of the oldest receipts still matches by digest", async () => {
  const rs = await run(6);
  const a = exportAnchor(rs);
  const c = checkAgainstAnchor(rs.slice(2), a);
  assert.deepEqual([c.status, c.ok, c.headIndex], ["contains", true, 3]);
});

test("an empty run against an anchor is not ok", async () => {
  const a = exportAnchor(await run(2));
  const c = checkAgainstAnchor([], a);
  assert.equal(c.status, "empty"); assert.equal(c.ok, false);
  assert.throws(() => exportAnchor([]), /no receipts/);
});

test("ECDSA-signed anchors verify with the public key, fail with another key, and fail when edited", async () => {
  const keys = IngressEngine.generateSigningKeys();
  const rs = await run(3, { signingPrivateKey: keys.privateKeyPem });
  const a = exportAnchor(rs, { signingPrivateKey: keys.privateKeyPem, note: "kept on the backup drive" });
  assert.equal(a.signatureAlg, "ecdsa-p256-sha256");
  assert.equal(a.keyId, keys.keyId);
  assert.deepEqual(verifyAnchor(a, keys.publicKeyPem), { digestOk: true, signatureOk: true, formatOk: true, keyId: keys.keyId });
  const other = IngressEngine.generateSigningKeys();
  assert.equal(verifyAnchor(a, other.publicKeyPem).signatureOk, false);
  const edited = { ...a, count: 2 } as ChainAnchor;
  assert.equal(verifyAnchor(edited, keys.publicKeyPem).digestOk, false);
  // an edited anchor fails the chain check even though the run itself is fine
  const v = IngressEngine.verifyChain(rs, keys.publicKeyPem, { anchor: edited });
  assert.equal(v.ok, false);
  assert.ok(v.problems.some((p) => /anchor: its digest/.test(p)));
  assert.ok(IngressEngine.verifyChain(rs, keys.publicKeyPem, { anchor: a }).ok);
  assert.equal(IngressEngine.verifyChain(rs, keys.publicKeyPem, { anchor: a }).anchor?.signatureOk, true);
});

test("HMAC-signed anchors carry the same key id as the receipts and verify with the secret", async () => {
  const secret = "receipt-hmac-secret-for-tests-0123456789";
  const rs = await run(2, { signingKey: secret });
  const a = exportAnchor(rs, { signingKey: secret });
  assert.equal(a.signatureAlg, "hmac-sha256");
  assert.equal(verifyAnchor(a, secret).signatureOk, true);
  assert.equal(verifyAnchor(a, "wrong-secret").signatureOk, false);
  assert.equal(verifyAnchor(a).signatureOk, null);
});

test("CLI: ingress anchor writes an anchor; --verify-chain --anchor reports a shortened log and exits 1", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ingress-anchor-"));
  const rs = await run(4);
  const full = rs.map((r) => JSON.stringify(r)).join("\n") + "\n";
  const anchorFile = join(dir, "anchor.json");
  const made = spawnSync(process.execPath, [cli, "anchor", `--out=${anchorFile}`], { input: full, encoding: "utf8", env: { ...process.env, INGRESS_SIGNING_PRIVATE_KEY_FILE: "", INGRESS_SIGNING_PRIVATE_KEY: "", INGRESS_SIGNING_KEY: "" } });
  assert.equal(made.status, 0, made.stderr);
  assert.match(made.stderr, /unsigned/);
  const a = JSON.parse(readFileSync(anchorFile, "utf8")) as ChainAnchor;
  assert.equal(a.count, 4);
  const ok = spawnSync(process.execPath, [cli, "--verify-chain", `--anchor=${anchorFile}`], { input: full, encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /anchor: contains/);
  const short = rs.slice(0, 2).map((r) => JSON.stringify(r)).join("\n") + "\n";
  const bad = spawnSync(process.execPath, [cli, "--verify-chain", `--anchor=${anchorFile}`], { input: short, encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /anchor: shorter/);
  const none = spawnSync(process.execPath, [cli, "--verify-chain"], { input: short, encoding: "utf8" });
  assert.equal(none.status, 0);
  assert.match(none.stdout, /anchor: none given/);
});

test("CLI: --anchor-cmd hands the anchor to the named command on stdin; nothing runs without it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ingress-anchor-cmd-"));
  const rs = await run(2);
  const target = join(dir, "copy.json");
  const input = JSON.stringify(rs);
  const r = spawnSync(process.execPath, [cli, "anchor", `--anchor-cmd=cat > ${JSON.stringify(target)}`], { input, encoding: "utf8", env: { ...process.env, INGRESS_SIGNING_PRIVATE_KEY_FILE: "", INGRESS_SIGNING_PRIVATE_KEY: "", INGRESS_SIGNING_KEY: "" } });
  assert.equal(r.status, 0, r.stderr);
  const printed = JSON.parse(r.stdout) as ChainAnchor;
  assert.deepEqual(JSON.parse(readFileSync(target, "utf8")), printed);
  const failing = spawnSync(process.execPath, [cli, "anchor", "--anchor-cmd=exit 3"], { input, encoding: "utf8", env: { ...process.env, INGRESS_SIGNING_PRIVATE_KEY_FILE: "", INGRESS_SIGNING_PRIVATE_KEY: "", INGRESS_SIGNING_KEY: "" } });
  assert.equal(failing.status, 1);
  assert.match(failing.stderr, /--anchor-cmd failed/);
  writeFileSync(join(dir, "unused"), "");
});
