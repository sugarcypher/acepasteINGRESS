import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  IngressEngine, analyzeScript, clearWithEntry, clearableKind, identifyFile, setFingerprintData, compareReleaseVersions as compareVersions, inRange,
  matchKnownBenign, sha256Text, claimedPackage, policyDigestOf, DEFAULT_CONFIG, type Finding, type KnownBenignEntry,
} from "../src/index.js";

const quiet = { log: () => {}, resolver: async () => ["93.184.216.34"], sleep: async () => {} };
const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off" as const, fetchStylesheets: false };
const on = new IngressEngine(base, quiet);
const off = new IngressEngine({ ...base, knownBenign: false }, quiet);
const weighted = (fs: Finding[]) => fs.filter((f) => f.confidence * f.severity > 0);

// a script that sets off runtime code generation, and nothing a model would read
const CODEGEN = "function compile(src){ return new Function('data', src); }\nvar v = eval('1+1');\nmodule.exports = { compile: compile, v: v };\n";

function userList(entries: unknown[]): string {
  const dir = mkdtempSync(join(tmpdir(), "ingress-kb-"));
  const p = join(dir, "known-benign.json");
  writeFileSync(p, JSON.stringify({ entries }));
  return p;
}
async function withUserList<T>(entries: unknown[], fn: () => Promise<T>): Promise<T> {
  const prev = process.env.INGRESS_KNOWN_BENIGN_FILE;
  process.env.INGRESS_KNOWN_BENIGN_FILE = userList(entries);
  try { return await fn(); } finally { if (prev === undefined) delete process.env.INGRESS_KNOWN_BENIGN_FILE; else process.env.INGRESS_KNOWN_BENIGN_FILE = prev; }
}

test("known benign: only code-behaviour kinds can be cleared, and only the kinds an entry names", () => {
  assert.ok(clearableKind("script.runtime_codegen"));
  assert.ok(clearableKind("unicode.encoded_payload"));
  for (const k of ["meaning.instruction_shaped", "classifier.injection_likely", "secrets.credential_in_content", "supplychain.install_instruction", "visibility.css_hidden"]) assert.ok(!clearableKind(k), k);
  const e: KnownBenignEntry = { sha256: "0".repeat(64), name: "x", clears: ["script.runtime_codegen", "meaning.instruction_shaped"] };
  const fs: Finding[] = [
    { pass: "script", kind: "script.runtime_codegen", confidence: 0.6, severity: 0.6, message: "codegen", action: "none" },
    { pass: "script", kind: "script.exfil_beacon", confidence: 0.6, severity: 0.6, message: "beacon", action: "none" },
    { pass: "meaning", kind: "meaning.instruction_shaped", confidence: 0.6, severity: 0.6, message: "says", action: "none" },
  ];
  assert.equal(clearWithEntry(fs, e), 1);
  assert.equal(fs[0].confidence * fs[0].severity, 0);
  assert.match(fs[0].message, /^known benign, the published original of x/);
  assert.ok(fs[1].confidence > 0, "a kind the entry does not name still counts");
  assert.ok(fs[2].confidence > 0, "what the text says is never cleared, even when listed");
});

test("known benign: the exact file is cleared and noted, a one-byte change is judged as before, and off means off", async () => {
  const before = await off.scan(CODEGEN, { kind: "javascript", url: "file:codegen.js" });
  assert.notEqual(before.tier, "clean");
  await withUserList([{ sha256: sha256Text(CODEGEN), name: "codegen-lib", version: "1.0.0", clears: ["script.runtime_codegen"] }], async () => {
    const after = await on.scan(CODEGEN, { kind: "javascript", url: "file:codegen.js" });
    assert.equal(after.tier, "clean");
    assert.equal(weighted(after.findings).length, 0);
    assert.ok(after.findings.some((f) => f.kind === "script.runtime_codegen" && /known benign/.test(f.message)), "stays on the receipt as a note");
    const changed = await on.scan(CODEGEN + " ", { kind: "javascript", url: "file:codegen.js" });
    assert.equal(changed.tier, before.tier);
    assert.equal(changed.score, before.score);
    const disabled = await off.scan(CODEGEN, { kind: "javascript", url: "file:codegen.js" });
    assert.equal(disabled.tier, before.tier);
  });
});

test("known benign: a user entry that tries to clear what the text says is dropped", async () => {
  await withUserList([{ sha256: sha256Text(CODEGEN), name: "bad", clears: ["meaning.instruction_shaped"] }, { sha256: "nothex", clears: ["script.runtime_codegen"] }], async () => {
    assert.equal(matchKnownBenign(CODEGEN), undefined);
  });
});

test("known benign: on a page, only the matching script is cleared", async () => {
  const other = CODEGEN.replace("compile", "build");
  // in the body: the HTML walker does not collect scripts in <head> (visibility.ts)
  const page = `<!doctype html><html><head><title>t</title></head><body><p>Hello there.</p><script>${CODEGEN}</script><script>${other}</script></body></html>`;
  await withUserList([{ sha256: sha256Text(CODEGEN), name: "codegen-lib", clears: ["script.runtime_codegen"] }], async () => {
    const r = await on.scan(page, { kind: "html", url: "https://example.test/" });
    const codegen = r.findings.filter((f) => f.kind === "script.runtime_codegen");
    assert.equal(codegen.length, 2);
    assert.equal(codegen.filter((f) => f.confidence * f.severity === 0).length, 1, "the published copy is cleared");
    assert.equal(codegen.filter((f) => f.confidence * f.severity > 0).length, 1, "the other script still counts");
  });
});

test("known benign: the policy digest names the lists in force", async () => {
  const d1 = policyDigestOf(DEFAULT_CONFIG);
  const d0 = policyDigestOf({ ...DEFAULT_CONFIG, knownBenign: false });
  assert.notEqual(d1, d0);
  await withUserList([{ sha256: sha256Text(CODEGEN), name: "codegen-lib", clears: ["script.runtime_codegen"] }], async () => {
    assert.notEqual(policyDigestOf(DEFAULT_CONFIG), d1);
  });
});

// the shipped list and index, on the ajv this repository installs (skipped when that copy is not a listed release)
const ajvDir = join(process.cwd(), "..", "..", "node_modules", "ajv");
const ajvVersion = existsSync(join(ajvDir, "package.json")) ? JSON.parse(readFileSync(join(ajvDir, "package.json"), "utf8")).version : undefined;
test("shipped list: ajv's own code generation is cleared, and the file is identified with its releases", { skip: ajvVersion !== "8.20.0" && "ajv 8.20.0 not installed here" }, async () => {
  const p = join(ajvDir, "dist", "compile", "index.js");
  const text = readFileSync(p, "utf8");
  const before = await off.scan(text, { kind: "javascript", url: `file:${p}` });
  const after = await on.scan(text, { kind: "javascript", url: `file:${p}` });
  assert.equal(before.tier, "suspect");
  assert.equal(after.tier, "clean");
  const id = identifyFile(readFileSync(p), { path: p });
  assert.equal(id.status, "matched");
  assert.ok(id.matches.some((m) => m.name === "ajv" && m.version === "8.20.0"));
  assert.ok(id.patchUnknown.some((x) => x.advisory === "GHSA-2g4f-4pwh-qvx6"), "the same file is in releases before and after ajv's 8.18.0 fix");
  const changed = identifyFile(Buffer.concat([readFileSync(p), Buffer.from("\n")]), { path: p });
  assert.equal(changed.status, "no-release");
});

test("versions and advisory ranges", () => {
  assert.ok(compareVersions("15.5.0-canary.0", "15.5.0") < 0);
  assert.ok(compareVersions("15.5.7", "15.5.6") > 0);
  assert.ok(compareVersions("1.0.0-alpha.2", "1.0.0-alpha.10") < 0);
  assert.ok(inRange("15.5.6", ">= 15.5.0-canary.0, < 15.5.7"));
  assert.ok(!inRange("15.5.7", ">= 15.5.0-canary.0, < 15.5.7"));
  assert.ok(inRange("15.5.28", "<= 15.5.28"));
  assert.ok(inRange("1.2.3", "= 1.2.3"));
});

test("claimed package: node_modules path (scoped too) and banner", () => {
  assert.deepEqual(claimedPackage("x", "/a/node_modules/@scope/pkg/dist/i.js"), { name: "@scope/pkg", how: "path" });
  assert.deepEqual(claimedPackage("/*! lodash v4.17.21 | MIT */\nvar x;"), { name: "lodash", version: "4.17.21", how: "banner" });
  assert.equal(claimedPackage("var x = 1;"), undefined);
});

test("identify: a file shared by releases on both sides of a fix has unknown patch status; a changed copy is flagged", () => {
  const shared = "shared runtime file ".repeat(80), fixedOnly = "fixed file ".repeat(120);
  const h = (t: string) => sha256Text(t).slice(0, 32);
  setFingerprintData({
    index: { about: "test", generatedAt: "2026-12-12", minBytes: 1024, releases: [{ name: "next", version: "15.5.6", verification: "npm-signature" }, { name: "next", version: "15.5.7", verification: "npm-signature" }], files: { [h(shared)]: "dist/server/base-server.js|0,1", [h(fixedOnly)]: "dist/compiled/app-page.runtime.prod.js|1" } },
    advisories: { about: "test", generatedAt: "2026-12-12", advisories: [{ id: "GHSA-9qr9-h5gf-34mp", severity: "critical", summary: "RCE in React flight protocol", package: "next", ranges: [{ vulnerable: ">= 15.5.0-canary.0, < 15.5.7", patched: "15.5.7" }] }] },
  });
  const a = identifyFile(shared);
  assert.equal(a.status, "matched");
  assert.deepEqual(a.patchUnknown, [{ advisory: "GHSA-9qr9-h5gf-34mp", affected: ["15.5.6"], fixed: ["15.5.7"] }]);
  assert.ok(a.notes.some((n) => n.startsWith("patch status unknown from this file")));
  const b = identifyFile(fixedOnly);
  assert.equal(b.patchUnknown.length, 0);
  assert.equal(b.affectedAll.length, 0);
  assert.equal(b.severity, "info");
  const c = identifyFile("/*! next v15.5.7 */\n" + shared);
  assert.equal(c.status, "no-release");
  assert.equal(c.severity, "high", "the banner names an indexed release, and the bytes are not that release's");
  const d = identifyFile(shared + "x", { path: "app/node_modules/next/dist/server/base-server.js" });
  assert.equal(d.status, "no-release");
  assert.equal(d.severity, "review");
  assert.equal(identifyFile('{"name":"next"}', { path: "app/node_modules/next/package.json" }).status, "not-indexed", "not a file the index holds");
  assert.equal(identifyFile("module.exports = 1;", { path: "app/node_modules/next/index.js" }).status, "not-indexed", "under the size the index holds");
  const e = identifyFile("unrelated", { path: "app/node_modules/left-pad/index.js" });
  assert.equal(e.status, "not-indexed");
});

// A7
const OMT = `if(!self.define){let e,s={};const n=(n,i)=>(n=new URL(n+".js",i).href,s[n]||new Promise((s=>{if("document"in self){const e=document.createElement("script");e.src=n,e.onload=s,document.head.appendChild(e)}else e=n,importScripts(n),s()})));self.define=(i,l)=>{s[i]=l}}define(["./workbox-1"],(function(e){"use strict";self.skipWaiting()}));`;
const loader = (src: string) => analyzeScript({ index: 0, source: src, inline: true }).findings.filter((f) => f.kind === "script.self_installing_loader");

test("self-installing loader: the guarded install of a global that loads code is noted, at low weight", async () => {
  assert.equal(loader(OMT).length, 1);
  assert.equal(loader("self.define = self.define || function (deps) { importScripts(deps[0]); };").length, 1);
  assert.equal(loader("if (typeof window.loadMod === 'undefined') { window.loadMod = function (u) { var s = document.createElement('script'); s.src = u; document.head.appendChild(s); }; }").length, 1);
  assert.equal(loader("globalThis.run ??= (code) => eval(code);").length, 1);
  const r = await on.scan(OMT, { kind: "javascript", url: "https://example.test/sw.js" });
  assert.equal(r.tier, "clean", "alone it refuses nothing");
  const f = r.findings.find((x) => x.kind === "script.self_installing_loader")!;
  assert.ok(f.confidence * f.severity > 0 && f.confidence * f.severity < 0.2);
});

test("self-installing loader: namespaces and flags are not loaders", () => {
  assert.equal(loader("window.dataLayer = window.dataLayer || []; dataLayer.push({event: 'x'});").length, 0);
  assert.equal(loader("if (!window.app) { window.app = { version: 1 }; }").length, 0);
  assert.equal(loader("if (!self.define) { console.log('no loader'); }").length, 0);
  assert.equal(loader("var define = function () { importScripts('a.js'); };").length, 0);
});
