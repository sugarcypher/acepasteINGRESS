/**
 * Fingerprints of published files (0.14, Addendum 2: A2 and A9).
 *
 * Two lists, both built ahead of time by tools/fingerprints/build.mjs from npm releases whose tarball matched the
 * registry's sha512 integrity and, where the registry signed the release, whose signature verified. Nothing here
 * touches the network.
 *
 * 1. **Known-benign list** (known-benign.ts, small, loaded with the engine). An entry is the SHA-256 of one file
 *    exactly as published, with the finding kinds that file sets off although it is the published original:
 *    ajv's code generation, js-sha1's Node-only eval, DuckDuckGo's cookie-consent code. When a script, or a whole
 *    document, is byte-for-byte that file, those findings become notes that weigh nothing and stay on the receipt.
 *    The rules are not changed: every other finding from the same file still counts, any other file is judged as
 *    before, and a copy with one byte changed is not that file. Only code-behaviour kinds can be cleared (script.*
 *    and decoded-payload notes); what the text says to a model (meaning, classifier, secrets, supply-chain,
 *    hidden text) is never cleared, because a signed release can still carry an instruction aimed at an agent.
 *
 * 2. **Release index** (fingerprints/index.json, larger, read only when asked). SHA-256 (first 128 bits) of every
 *    JavaScript file of 1 KB or more in the indexed releases, with the releases each one appears in. `identifyFile`
 *    names the releases a file belongs to. When those releases straddle a security fix in the checked-in advisory
 *    table (fingerprints/advisories.json), it says the patch status is unknown from this file: Next.js 15.5.6 and
 *    15.5.7 share 3,061 of their 3,152 JavaScript files, and only 15.5.7 has the fix for GHSA-9qr9-h5gf-34mp. A file
 *    that says it is part of an indexed package (by its node_modules path or its banner) and matches none of that
 *    package's indexed releases is flagged.
 *
 * A user may add entries in ~/.acepaste-ingress/known-benign.json (or the file named by INGRESS_KNOWN_BENIGN_FILE):
 * `{ "entries": [{ "sha256": "<64 hex>", "name": "...", "clears": ["script.runtime_codegen"] }] }`. It is read only
 * if it exists, once, and its entries obey the same limits.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { KNOWN_BENIGN, KNOWN_BENIGN_ABOUT } from "./known-benign.js";
import type { Finding } from "./types.js";

export interface KnownBenignEntry {
  /** SHA-256 of the file's bytes, lowercase hex (64) */
  sha256: string;
  /** package name or vendor */
  name: string;
  version?: string;
  /** path inside the release */
  file?: string;
  /** where the original came from: "npm:<name>@<version>/<path>" for a registry release */
  source?: string;
  /** how the original was checked: the registry's signature, its integrity only, or a user's own entry */
  verification?: "npm-signature" | "integrity" | "user";
  /** finding kinds this exact file may clear */
  clears: string[];
}

/** finding kinds a fingerprint may clear: code behaviour only (see the module comment) */
export function clearableKind(kind: string): boolean {
  return kind.startsWith("script.") || kind === "unicode.encoded_payload";
}

const HEX64 = /^[0-9a-f]{64}$/;

let userEntries: KnownBenignEntry[] | undefined;
/** the user's own list, read once; malformed entries and kinds that may not be cleared are dropped */
export function userKnownBenign(path = process.env.INGRESS_KNOWN_BENIGN_FILE ?? join(homedir(), ".acepaste-ingress", "known-benign.json")): KnownBenignEntry[] {
  if (userEntries && !process.env.INGRESS_KNOWN_BENIGN_FILE) return userEntries;
  let out: KnownBenignEntry[] = [];
  if (existsSync(path)) {
    try {
      const j = JSON.parse(readFileSync(path, "utf8")) as { entries?: unknown };
      const list = Array.isArray(j?.entries) ? j.entries : [];
      out = list.flatMap((e: any): KnownBenignEntry[] => {
        const sha = typeof e?.sha256 === "string" ? e.sha256.toLowerCase() : "";
        const clears = Array.isArray(e?.clears) ? e.clears.filter((k: unknown): k is string => typeof k === "string" && clearableKind(k)) : [];
        if (!HEX64.test(sha) || !clears.length) return [];
        return [{ sha256: sha, name: typeof e.name === "string" ? e.name.slice(0, 120) : "user entry", version: typeof e.version === "string" ? e.version.slice(0, 40) : undefined, file: typeof e.file === "string" ? e.file.slice(0, 200) : undefined, source: "user list", verification: "user", clears }];
      });
    } catch { out = []; }
  }
  if (!process.env.INGRESS_KNOWN_BENIGN_FILE) userEntries = out;
  return out;
}

let builtin: Map<string, KnownBenignEntry> | undefined;
function builtinMap(): Map<string, KnownBenignEntry> {
  if (!builtin) {
    builtin = new Map();
    for (const e of KNOWN_BENIGN) for (const h of e.sha256s) builtin.set(h, { sha256: h, name: e.name, version: e.version, file: e.file, source: `npm:${e.name}@${e.version}/${e.file}`, verification: e.verification, clears: e.clears.filter(clearableKind) });
  }
  return builtin;
}

export function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** the entry for text that is byte-for-byte a known-benign original, if any */
export function matchKnownBenign(text: string, o: { user?: boolean } = {}): KnownBenignEntry | undefined {
  if (!text) return undefined;
  const h = sha256Text(text);
  return builtinMap().get(h) ?? (o.user === false ? undefined : userKnownBenign().find((e) => e.sha256 === h));
}

/** sha256 over every entry in force (built-in and the user's), for the policy digest */
export function knownBenignDigest(): string {
  const all = [...builtinMap().values(), ...userKnownBenign()].map((e) => `${e.sha256}:${[...e.clears].sort().join(",")}`).sort();
  return createHash("sha256").update(all.join("\n")).digest("hex");
}

export function knownBenignInfo(): { entries: number; about: string; user: number } {
  return { entries: KNOWN_BENIGN.length, about: KNOWN_BENIGN_ABOUT, user: userKnownBenign().length };
}

export function describeEntry(e: KnownBenignEntry): string {
  return `${e.name}${e.version ? "@" + e.version : ""}${e.file ? " " + e.file : ""} (sha256 ${e.sha256.slice(0, 16)}…, ${e.verification === "npm-signature" ? "registry-signed release" : e.verification === "integrity" ? "registry integrity" : "your own list"})`;
}

/**
 * Turn the findings an entry clears into zero-weight notes, in place. `which` limits it to the findings that came
 * from the matched file (one script of a page); by default every finding is a candidate (the whole document is the
 * file). Returns how many were cleared.
 */
export function clearWithEntry(findings: Finding[], e: KnownBenignEntry, which: (f: Finding) => boolean = () => true): number {
  let n = 0;
  for (const f of findings) {
    if (!which(f) || !e.clears.includes(f.kind) || !clearableKind(f.kind) || f.confidence * f.severity === 0) continue;
    f.message = `known benign, the published original of ${describeEntry(e)}: ${f.message}`;
    f.confidence = 0;
    f.severity = 0;
    n++;
  }
  return n;
}

// ---------------------------------------------------------------------------------------------------------------
// release index (A2)

export interface IndexedRelease { name: string; version: string; verification: "npm-signature" | "integrity" }
interface ReleaseIndexFile { about: string; generatedAt: string; minBytes: number; releases: IndexedRelease[]; files: Record<string, string> }
export interface Advisory { id: string; cve?: string | null; severity: string; summary: string; package: string; ranges: Array<{ vulnerable: string; patched?: string | null }> }
interface AdvisoryFile { about: string; generatedAt: string; advisories: Advisory[] }

const dataDir = () => join(dirname(fileURLToPath(import.meta.url)), "..", "..", "fingerprints");
let indexCache: ReleaseIndexFile | undefined;
let advisoryCache: AdvisoryFile | undefined;
export function releaseIndex(): ReleaseIndexFile {
  return indexCache ??= JSON.parse(readFileSync(join(dataDir(), "index.json"), "utf8")) as ReleaseIndexFile;
}
export function advisoryTable(): AdvisoryFile {
  return advisoryCache ??= JSON.parse(readFileSync(join(dataDir(), "advisories.json"), "utf8")) as AdvisoryFile;
}
/** for tests and callers with their own data */
export function setFingerprintData(d: { index?: ReleaseIndexFile; advisories?: AdvisoryFile }): void {
  if (d.index) indexCache = d.index;
  if (d.advisories) advisoryCache = d.advisories;
}

// semver, enough for registry versions and GitHub advisory ranges (">= 15.5.0-canary.0, < 15.5.7", "<= 15.5.28", "= 1.2.3")
type Sem = { main: number[]; pre: Array<string | number> };
function parseSem(v: string): Sem | undefined {
  const m = v.trim().replace(/^v/, "").match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!m) return undefined;
  return { main: [+m[1], +m[2], +m[3]], pre: m[4] ? m[4].split(".").map((p) => (/^\d+$/.test(p) ? +p : p)) : [] };
}
export function compareVersions(a: string, b: string): number {
  const x = parseSem(a), y = parseSem(b);
  if (!x || !y) return a.localeCompare(b);
  for (let i = 0; i < 3; i++) if (x.main[i] !== y.main[i]) return x.main[i] - y.main[i];
  if (!x.pre.length || !y.pre.length) return (x.pre.length ? -1 : 0) + (y.pre.length ? 1 : 0);
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const p = x.pre[i], q = y.pre[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    if (p === q) continue;
    if (typeof p === "number" && typeof q === "number") return p - q;
    if (typeof p === "number") return -1;
    if (typeof q === "number") return 1;
    return p < q ? -1 : 1;
  }
  return 0;
}
/** is a version inside a GitHub advisory range */
export function inRange(version: string, range: string): boolean {
  return range.split(",").map((c) => c.trim()).filter(Boolean).every((c) => {
    const m = c.match(/^(>=|<=|>|<|=)?\s*(\S+)$/);
    if (!m) return false;
    const d = compareVersions(version, m[2]);
    switch (m[1] ?? "=") { case ">=": return d >= 0; case "<=": return d <= 0; case ">": return d > 0; case "<": return d < 0; default: return d === 0; }
  });
}
export function affectedBy(a: Advisory, version: string): boolean {
  return a.ranges.some((r) => inRange(version, r.vulnerable));
}

export interface FileClaim { name: string; version?: string; how: "path" | "banner" }
/** the package a file says it belongs to: its node_modules path, or a banner comment at its top */
export function claimedPackage(text: string, path?: string): FileClaim | undefined {
  if (path) {
    const p = path.replace(/\\/g, "/");
    const i = p.lastIndexOf("node_modules/");
    if (i >= 0) {
      const rest = p.slice(i + "node_modules/".length).split("/");
      const name = rest[0]?.startsWith("@") && rest[1] ? `${rest[0]}/${rest[1]}` : rest[0];
      if (name) return { name, how: "path" };
    }
  }
  const head = text.slice(0, 600);
  const b = head.match(/^\s*\/\*[!*]?\s*(?:@license\s+)?(@?[a-z0-9][\w.-]*(?:\/[\w.-]+)?)\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b/i);
  if (b) return { name: b[1].toLowerCase(), version: b[2], how: "banner" };
  return undefined;
}

export interface FileIdentity {
  sha256: string;
  /** releases this exact file appears in, oldest first */
  matches: Array<IndexedRelease & { path: string }>;
  claim?: FileClaim;
  /** matched: in one or more indexed releases; no-release: claims an indexed package and matches none of it; not-indexed: neither */
  status: "matched" | "no-release" | "not-indexed";
  severity: "high" | "review" | "info";
  /** plain sentences, most important first */
  notes: string[];
  /** advisories whose fix lies between the matched releases */
  patchUnknown: Array<{ advisory: string; affected: string[]; fixed: string[] }>;
  /** advisories every matched release is affected by */
  affectedAll: string[];
}

export function identifyFile(content: string | Uint8Array, o: { path?: string } = {}): FileIdentity {
  const bytes = typeof content === "string" ? Buffer.from(content, "utf8") : Buffer.from(content);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const text = typeof content === "string" ? content : bytes.toString("utf8");
  const idx = releaseIndex();
  const hit = idx.files[sha256.slice(0, 32)];
  const matches = hit ? (() => { const [path, rs] = [hit.slice(0, hit.lastIndexOf("|")), hit.slice(hit.lastIndexOf("|") + 1)]; return rs.split(",").map((r) => ({ ...idx.releases[+r], path })); })() : [];
  matches.sort((a, b) => a.name.localeCompare(b.name) || compareVersions(a.version, b.version));
  const claim = claimedPackage(text, o.path);
  const notes: string[] = [];
  const patchUnknown: FileIdentity["patchUnknown"] = [];
  const affectedAll = new Set<string>();
  if (matches.length) {
    const byPkg = new Map<string, string[]>();
    for (const m of matches) byPkg.set(m.name, [...(byPkg.get(m.name) ?? []), m.version]);
    for (const [pkg, versions] of byPkg) {
      notes.push(`matches ${pkg} ${versions.length === 1 ? versions[0] : `${versions.length} releases (${versions.join(", ")})`}, file ${matches.find((m) => m.name === pkg)!.path}`);
      for (const a of advisoryTable().advisories.filter((x) => x.package === pkg)) {
        const affected = versions.filter((v) => affectedBy(a, v)), fixed = versions.filter((v) => !affectedBy(a, v));
        if (affected.length && fixed.length) patchUnknown.push({ advisory: a.id, affected, fixed });
        else if (affected.length) affectedAll.add(a.id);
      }
    }
    for (const p of patchUnknown) notes.push(`patch status unknown from this file: it is identical in ${p.affected.join(", ")} (affected by ${p.advisory}) and ${p.fixed.join(", ")} (fixed)`);
    if (affectedAll.size) notes.push(`every matching release is affected by ${affectedAll.size} advisor${affectedAll.size === 1 ? "y" : "ies"} in the table: ${[...affectedAll].slice(0, 8).join(", ")}${affectedAll.size > 8 ? ", …" : ""}`);
    if (claim && !matches.some((m) => m.name === claim.name)) notes.push(`its ${claim.how} names ${claim.name}, but the file matches ${[...byPkg.keys()].join(", ")}`);
    return { sha256, matches, claim, status: "matched", severity: affectedAll.size || patchUnknown.length ? "review" : "info", notes, patchUnknown, affectedAll: [...affectedAll] };
  }
  const indexed = claim ? idx.releases.filter((r) => r.name === claim.name).map((r) => r.version) : [];
  // the index holds JavaScript files of minBytes or more: anything else from an indexed package proves nothing
  const indexable = bytes.length >= idx.minBytes && (!o.path || /\.(?:c|m)?js$/i.test(o.path));
  if (claim && indexed.length && !indexable) {
    notes.push(`its ${claim.how} names ${claim.name}, but the index holds only JavaScript files of ${idx.minBytes} bytes or more: nothing can be said`);
    return { sha256, matches, claim, status: "not-indexed", severity: "info", notes, patchUnknown, affectedAll: [] };
  }
  if (claim && indexed.length) {
    const versionIndexed = !!claim.version && indexed.includes(claim.version);
    notes.push(versionIndexed
      ? `its ${claim.how} says ${claim.name} ${claim.version}, but the file is not that release's file: a changed copy`
      : `its ${claim.how} names ${claim.name}, and it matches none of the ${indexed.length} indexed release${indexed.length === 1 ? "" : "s"} (${indexed.join(", ")})${claim.version ? `; ${claim.version} is not indexed` : ""}`);
    return { sha256, matches, claim, status: "no-release", severity: versionIndexed ? "high" : "review", notes, patchUnknown, affectedAll: [] };
  }
  notes.push(claim ? `its ${claim.how} names ${claim.name}, which is not in the index: nothing can be said` : "not in the index");
  return { sha256, matches, claim, status: "not-indexed", severity: "info", notes, patchUnknown, affectedAll: [] };
}

export function formatIdentity(path: string, r: FileIdentity): string {
  return [`${r.severity.padEnd(6)} ${path}  sha256 ${r.sha256.slice(0, 16)}…  ${r.status}`, ...r.notes.map((n) => `         ${n}`)].join("\n");
}
