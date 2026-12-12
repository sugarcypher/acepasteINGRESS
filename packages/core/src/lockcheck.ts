/**
 * ingress lockcheck: compare what a project's lockfiles say with what is installed, and look up known
 * vulnerabilities in the locked versions.
 *
 * A lockfile is a promise about what runs. An installed tree that has drifted from it (a different version, a
 * package the lockfile never named, one it names that is missing, contents that differ from the recorded hash)
 * means the code on this machine is not the code that was reviewed. Agents install packages by hand and leave
 * exactly that behind.
 *
 *   lockfiles   package-lock.json, npm-shrinkwrap.json, yarn.lock (v1 and berry), pnpm-lock.yaml,
 *               requirements*.txt, poetry.lock
 *   installed   node_modules (npm and yarn layouts, pnpm's node_modules/.pnpm), Python site-packages
 *               (.venv, venv, env, or --site-packages) read from *.dist-info / *.egg-info metadata
 *
 *   drift-version    installed version differs from the lockfile                                    review
 *   drift-missing    locked but not installed (optional and other-platform packages are left out)  review
 *   drift-extra      installed but not in the lockfile                                             review
 *   drift-integrity  the hash recorded at install time differs from the lockfile's, or (with       high
 *                    --verify-records) an installed Python file differs from its RECORD hash
 *   lock-stale       the installed tree was made from a different lockfile (npm's hidden            review
 *                    node_modules/.package-lock.json, pnpm's node_modules/.pnpm/lock.yaml)
 *   vulnerable       a locked or installed version has a published advisory (OSV)                   high / review
 *   unpinned         a requirement with no exact version: what is installed can change any day     info
 *
 * Network: none by default. `--osv` asks api.osv.dev (one batch query, then the details of at most 100
 * advisories); `--osv-db=<dir>` reads OSV records (JSON files, for example an unzipped
 * osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip) and contacts nothing. Nothing is changed.
 */

import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import { HONEST_USER_AGENT } from "./acquire.js";
import { normalizePypi, type Ecosystem, type PkgSeverity } from "./pkgcheck.js";

export interface LockEntry {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** npm layout: the install path, "node_modules/a/node_modules/b" */
  path?: string;
  integrity?: string;
  /** may legitimately be absent (optional dependency, another platform's binary, a dev-only group) */
  optional?: boolean;
  /** requirements: the constraint as written, when it is not an exact pin */
  constraint?: string;
}

export interface Installed { ecosystem: Ecosystem; name: string; version: string; path?: string; integrity?: string; at: string }

export interface LockFinding {
  id: "drift-version" | "drift-missing" | "drift-extra" | "drift-integrity" | "lock-stale" | "vulnerable" | "unpinned" | "no-install" | "parse-error" | "osv-error";
  severity: PkgSeverity;
  title: string;
  detail?: string;
  file?: string;
}

export interface LockfileReport {
  file: string;
  kind: "package-lock" | "shrinkwrap" | "yarn" | "pnpm" | "requirements" | "poetry";
  ecosystem: Ecosystem;
  locked: number;
  /** where the installed tree was read, and how many packages it holds; undefined when none was found */
  installed?: { at: string; count: number };
  findings: LockFinding[];
}

export interface LockcheckReport {
  dir: string;
  lockfiles: LockfileReport[];
  vulnerabilities: { source: "osv-api" | "osv-db" | "none"; checked: number };
  summary: { high: number; review: number; info: number };
}

export interface OsvRecord {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  affected?: Array<{ package?: { ecosystem?: string; name?: string }; versions?: string[]; ranges?: Array<{ type?: string; events?: Array<Record<string, string>> }> }>;
}

export type LockFetch = (url: string, init?: { method?: string; body?: string }) => Promise<{ status: number; json(): Promise<unknown> }>;

export interface LockcheckOptions {
  /** ask api.osv.dev about every locked version */
  osv?: boolean;
  /** read OSV records from this directory instead (offline) */
  osvDb?: string;
  /** a Python site-packages directory to compare requirements and poetry.lock with */
  sitePackages?: string;
  /** hash every installed Python file listed in its RECORD */
  verifyRecords?: boolean;
  /** how deep to look for lockfiles below dir (default 3) */
  depth?: number;
  fetch?: LockFetch;
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".venv", "venv", "env", ".tox", ".nox", "dist", "build", ".next", ".astro", ".wrangler", "__pycache__", ".cache", "site-packages", ".svn", ".hg"]);
const LOCK_NAMES: Record<string, LockfileReport["kind"]> = { "package-lock.json": "package-lock", "npm-shrinkwrap.json": "shrinkwrap", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "poetry.lock": "poetry" };
const isRequirements = (f: string) => /^requirements(?:[-_.][\w.-]*)?\.txt$/i.test(f);

const read = (p: string) => { try { return readFileSync(p, "utf8"); } catch { return undefined; } };
const json = (p: string): any => { const t = read(p); if (t === undefined) return undefined; try { return JSON.parse(t); } catch { return undefined; } };
const ls = (p: string) => { try { return readdirSync(p); } catch { return []; } };
const isRealDir = (p: string) => { try { const s = lstatSync(p); return s.isDirectory() && !s.isSymbolicLink(); } catch { return false; } };
const isDir = (p: string) => { try { return statSync(p).isDirectory(); } catch { return false; } };
const unq = (s: string) => s.trim().replace(/^['"]|['"]$/g, "");

// ---------- versions ----------

/** semver order (npm): numbers, then a prerelease sorts before its release */
export function compareSemver(a: string, b: string): number {
  const p = (v: string) => { const [core, pre] = v.replace(/^v/, "").split("+")[0].split(/-(.*)/s, 2); return { n: core.split(".").map((x) => Number.parseInt(x, 10) || 0), pre: pre ? pre.split(".") : [] }; };
  const x = p(a), y = p(b);
  for (let i = 0; i < 3; i++) if ((x.n[i] ?? 0) !== (y.n[i] ?? 0)) return (x.n[i] ?? 0) - (y.n[i] ?? 0);
  if (!x.pre.length || !y.pre.length) return (x.pre.length ? -1 : 0) + (y.pre.length ? 1 : 0);
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const s = x.pre[i], t = y.pre[i];
    if (s === undefined) return -1;
    if (t === undefined) return 1;
    const sn = /^\d+$/.test(s), tn = /^\d+$/.test(t);
    if (sn && tn && Number(s) !== Number(t)) return Number(s) - Number(t);
    if (sn !== tn) return sn ? -1 : 1;
    if (s !== t) return s < t ? -1 : 1;
  }
  return 0;
}

/** PEP 440 order, enough for advisories: release numbers, then dev < a < b < rc < final < post */
export function comparePep440(a: string, b: string): number {
  const p = (v: string) => {
    const m = /^v?(?:\d+!)?([\d.]+)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?/i.exec(v.trim().toLowerCase());
    if (!m) return { n: [0], rank: 3, k: 0, post: -1, dev: Infinity };
    const tag = m[2] ? ({ a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 } as Record<string, number>)[m[2]] : 3;
    return { n: m[1].split(".").filter(Boolean).map(Number), rank: tag, k: Number(m[3] || 0), post: m[4] ? Number(m[5] || 0) : -1, dev: m[6] !== undefined ? Number(m[6] || 0) : Infinity };
  };
  const x = p(a), y = p(b);
  for (let i = 0; i < Math.max(x.n.length, y.n.length); i++) if ((x.n[i] ?? 0) !== (y.n[i] ?? 0)) return (x.n[i] ?? 0) - (y.n[i] ?? 0);
  // a dev release of the final comes before its pre-releases
  const rank = (q: typeof x) => (q.rank === 3 && q.post < 0 && q.dev !== Infinity ? -1 : q.rank);
  if (rank(x) !== rank(y)) return rank(x) - rank(y);
  if (x.k !== y.k) return x.k - y.k;
  if (x.post !== y.post) return x.post - y.post;
  return x.dev === y.dev ? 0 : x.dev < y.dev ? -1 : 1;
}

const cmp = (eco: Ecosystem) => (eco === "npm" ? compareSemver : comparePep440);

/** does a PEP 440 version satisfy a requirement's specifiers ("&gt;=1.2,&lt;2", "~=1.4", "==1.*")? */
export function satisfiesPep440(version: string, spec: string): boolean {
  for (const part of spec.split(",").map((s) => s.trim()).filter(Boolean)) {
    const m = /^(===|==|!=|~=|>=|<=|>|<)\s*(.+)$/.exec(part);
    if (!m) continue;
    const [, op, want] = m;
    if (op === "===") { if (version !== want) return false; continue; }
    if ((op === "==" || op === "!=") && want.endsWith(".*")) {
      const prefix = want.slice(0, -2).split("."), have = version.split(".");
      const match = prefix.every((x, i) => Number(have[i] ?? 0) === Number(x));
      if ((op === "==") !== match) return false;
      continue;
    }
    const c = comparePep440(version, want);
    if (op === "==" && c !== 0) return false;
    if (op === "!=" && c === 0) return false;
    if (op === ">=" && c < 0) return false;
    if (op === "<=" && c > 0) return false;
    if (op === ">" && c <= 0) return false;
    if (op === "<" && c >= 0) return false;
    if (op === "~=") {
      const w = want.split(".");
      const upper = [...w.slice(0, Math.max(1, w.length - 1))];
      upper[upper.length - 1] = String(Number(upper[upper.length - 1]) + 1);
      if (c < 0 || comparePep440(version, upper.join(".")) >= 0) return false;
    }
  }
  return true;
}

// ---------- lockfile parsers ----------

const lastSegment = (path: string) => { const i = path.lastIndexOf("node_modules/"); return i >= 0 ? path.slice(i + 13) : path; };

/** package-lock.json / npm-shrinkwrap.json, lockfile versions 1 to 3, and npm's hidden node_modules/.package-lock.json */
export function parsePackageLock(text: string): LockEntry[] {
  const doc = JSON.parse(text);
  const out: LockEntry[] = [];
  if (doc && typeof doc.packages === "object" && doc.packages) {
    for (const [path, raw] of Object.entries<any>(doc.packages)) {
      if (!path || raw?.link || !raw?.version || !path.includes("node_modules/")) continue;
      out.push({ ecosystem: "npm", name: raw.name ?? lastSegment(path), version: String(raw.version), path, ...(raw.integrity ? { integrity: String(raw.integrity) } : {}), ...(raw.optional || raw.devOptional || raw.os || raw.cpu || raw.libc ? { optional: true } : {}) });
    }
    return out;
  }
  const walk = (deps: Record<string, any> | undefined, prefix: string) => {
    for (const [name, d] of Object.entries(deps ?? {})) {
      if (!d?.version || /^(?:file|link|git)/.test(String(d.version))) continue;
      const path = `${prefix}node_modules/${name}`;
      out.push({ ecosystem: "npm", name, version: String(d.version), path, ...(d.integrity ? { integrity: String(d.integrity) } : {}), ...(d.optional ? { optional: true } : {}) });
      walk(d.dependencies, `${path}/`);
    }
  };
  walk(doc?.dependencies, "");
  return out;
}

/** "name@1.2.3(peer@1)" or "/name@1.2.3" or "/name/1.2.3_peer" (pnpm keys, lockfile v5 to v9) */
function pnpmKey(key: string): { name: string; version: string } | undefined {
  let k = unq(key).replace(/:$/, "").replace(/^\//, "").replace(/\(.*$/, "");
  const at = k.lastIndexOf("@");
  if (at > 0) return { name: k.slice(0, at), version: k.slice(at + 1).split("_")[0] };
  k = k.split("_")[0];
  const slash = k.lastIndexOf("/");
  return slash > 0 ? { name: k.slice(0, slash), version: k.slice(slash + 1) } : undefined;
}

/** pnpm-lock.yaml (and pnpm's node_modules/.pnpm/lock.yaml): the packages and snapshots sections, read line by line */
export function parsePnpmLock(text: string): LockEntry[] {
  const byKey = new Map<string, LockEntry>();
  const optionalSnap = new Set<string>();
  let section = "", cur: LockEntry | undefined, curSnap: string | undefined;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) { section = line.replace(/:.*$/, ""); cur = undefined; curSnap = undefined; continue; }
    const entry = /^ {2}(\S.*):\s*$/.exec(line);
    if (entry && (section === "packages" || section === "snapshots")) {
      const nv = pnpmKey(entry[1]);
      cur = undefined; curSnap = undefined;
      if (!nv || /^(?:link|file):/.test(nv.version)) continue;
      const id = `${nv.name}@${nv.version}`;
      if (section === "packages") { cur = byKey.get(id) ?? { ecosystem: "npm", name: nv.name, version: nv.version }; byKey.set(id, cur); }
      else curSnap = id;
      continue;
    }
    const prop = /^ {4}(\w+):\s*(.*)$/.exec(line);
    if (!prop) continue;
    const [, k, v] = prop;
    if (cur) {
      if (k === "resolution") { const m = /integrity:\s*([^,}\s]+)/.exec(v); if (m) cur.integrity = m[1]; }
      if (k === "os" || k === "cpu" || k === "libc" || (k === "optional" && v.trim() === "true")) cur.optional = true;
      if (k === "dev" && v.trim() === "true") { /* v6: dev packages are still installed unless --prod */ }
    }
    if (curSnap && k === "optional" && v.trim() === "true") optionalSnap.add(curSnap);
  }
  for (const id of optionalSnap) { const e = byKey.get(id); if (e) e.optional = true; }
  return [...byKey.values()];
}

/** yarn.lock, classic (v1) and berry */
export function parseYarnLock(text: string): LockEntry[] {
  const out: LockEntry[] = [];
  let names: string[] = [], version: string | undefined, integrity: string | undefined;
  const flush = () => {
    if (version && names.length) for (const n of new Set(names)) out.push({ ecosystem: "npm", name: n, version, ...(integrity ? { integrity } : {}) });
    names = []; version = undefined; integrity = undefined;
  };
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith("#")) continue;
    if (/^\S/.test(line)) {
      flush();
      if (line.startsWith("__metadata")) continue;
      // "a@^1, a@^2:" or "\"@s/a@npm:^1\":"
      names = line.replace(/:\s*$/, "").split(/,\s*/).map((d) => { const s = unq(d); const at = s.lastIndexOf("@"); return at > 0 ? s.slice(0, at) : s; }).filter((n) => n && !n.includes("@workspace") && !n.endsWith("@patch"));
      continue;
    }
    const m = /^ {2}(version|integrity|resolution):?\s+"?([^"]+)"?\s*$/.exec(line);
    if (!m) continue;
    if (m[1] === "version") version = m[2];
    if (m[1] === "integrity") integrity = m[2];
    if (m[1] === "resolution" && /@(?:workspace|link|portal|file):/.test(m[2])) names = [];
  }
  flush();
  return out;
}

/** requirements*.txt: exact pins and other constraints; -r includes are followed (relative to the file, once) */
export function parseRequirements(text: string, file?: string, seen = new Set<string>()): LockEntry[] {
  const out: LockEntry[] = [];
  if (file) seen.add(file);
  for (let raw of text.split(/\r?\n/)) {
    raw = raw.replace(/\s+#.*$/, "").replace(/^#.*$/, "").trim();
    if (!raw) continue;
    const inc = /^(?:-r|--requirement)\s*=?\s*(\S+)/.exec(raw);
    if (inc) {
      if (file) { const p = join(dirname(file), inc[1]); const t = !seen.has(p) ? read(p) : undefined; if (t !== undefined) out.push(...parseRequirements(t, p, seen)); }
      continue;
    }
    if (raw.startsWith("-") || /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) || raw.startsWith(".") || raw.startsWith("/")) continue;
    const req = raw.split(";")[0].replace(/\s+--hash=\S+/g, "").trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$/.exec(req);
    if (!m) continue;
    const spec = m[2].trim();
    const pin = /^===?\s*([^\s,*]+)$/.exec(spec);
    out.push({ ecosystem: "pypi", name: normalizePypi(m[1]), version: pin ? pin[1] : "", ...(pin ? {} : { constraint: spec }) });
  }
  return out;
}

/** poetry.lock: every [[package]] block's name and version */
export function parsePoetryLock(text: string): LockEntry[] {
  const out: LockEntry[] = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (!name || !version) continue;
    const optional = /^optional\s*=\s*true/m.test(block) || (/^groups\s*=\s*\[([^\]]*)\]/m.test(block) && !/"main"/.test(/^groups\s*=\s*\[([^\]]*)\]/m.exec(block)![1])) || /^category\s*=\s*"dev"/m.test(block);
    out.push({ ecosystem: "pypi", name: normalizePypi(name), version, ...(optional ? { optional: true } : {}) });
  }
  return out;
}

// ---------- installed trees ----------

/** node_modules as npm and yarn lay it out: every real package directory, by path */
export function readNodeModules(root: string): Installed[] {
  const out: Installed[] = [];
  const visit = (nm: string, depth: number) => {
    if (depth > 12) return;
    for (const entry of ls(nm)) {
      if (entry.startsWith(".")) continue;
      const dirs = entry.startsWith("@") ? ls(join(nm, entry)).map((s) => join(entry, s)) : [entry];
      for (const d of dirs) {
        const at = join(nm, d);
        if (!isRealDir(at)) continue;
        const pj = json(join(at, "package.json"));
        if (pj?.name && pj?.version) out.push({ ecosystem: "npm", name: String(pj.name), version: String(pj.version), path: relative(root, at).split("\\").join("/"), at });
        if (isRealDir(join(at, "node_modules"))) visit(join(at, "node_modules"), depth + 1);
      }
    }
  };
  visit(join(root, "node_modules"), 0);
  return out;
}

/** pnpm's virtual store: node_modules/.pnpm/<key>/node_modules/<name>, real directories only */
export function readPnpmStore(root: string): Installed[] {
  const store = join(root, "node_modules", ".pnpm");
  const out: Installed[] = [];
  for (const key of ls(store)) {
    if (key === "node_modules" || key.endsWith(".yaml") || key.startsWith(".")) continue;
    const nm = join(store, key, "node_modules");
    for (const entry of ls(nm)) {
      const dirs = entry.startsWith("@") ? ls(join(nm, entry)).map((s) => join(entry, s)) : [entry];
      for (const d of dirs) {
        const at = join(nm, d);
        if (!isRealDir(at)) continue;
        const pj = json(join(at, "package.json"));
        if (pj?.name && pj?.version) out.push({ ecosystem: "npm", name: String(pj.name), version: String(pj.version), at });
      }
    }
  }
  return out;
}

/** where a project's Python environment keeps its packages */
export function findSitePackages(dir: string): string[] {
  const out: string[] = [];
  for (const env of [".venv", "venv", "env", ".env"]) {
    const base = join(dir, env);
    if (!isDir(base)) continue;
    for (const lib of ["lib", "lib64"]) for (const py of ls(join(base, lib)).filter((p) => /^python\d/.test(p))) { const sp = join(base, lib, py, "site-packages"); if (isDir(sp)) out.push(sp); }
    if (isDir(join(base, "Lib", "site-packages"))) out.push(join(base, "Lib", "site-packages"));
  }
  return [...new Set(out)];
}

/** installed Python distributions, from *.dist-info/METADATA and *.egg-info/PKG-INFO */
export function readSitePackages(sp: string): Installed[] {
  const out: Installed[] = [];
  for (const d of ls(sp)) {
    const meta = d.endsWith(".dist-info") ? read(join(sp, d, "METADATA")) : d.endsWith(".egg-info") ? (read(join(sp, d, "PKG-INFO")) ?? read(join(sp, d))) : undefined;
    if (meta === undefined) continue;
    const name = /^Name:\s*(.+)$/m.exec(meta)?.[1]?.trim(), version = /^Version:\s*(.+)$/m.exec(meta)?.[1]?.trim();
    if (name && version) out.push({ ecosystem: "pypi", name: normalizePypi(name), version, at: join(sp, d) });
  }
  return out;
}

/** files of one installed distribution whose contents no longer match the sha256 in its RECORD */
export function verifyRecord(distInfo: string): { checked: number; changed: string[]; missing: string[] } {
  const sp = dirname(distInfo);
  const rec = read(join(distInfo, "RECORD"));
  const r = { checked: 0, changed: [] as string[], missing: [] as string[] };
  if (rec === undefined) return r;
  for (const line of rec.split(/\r?\n/)) {
    const m = /^(.*),sha256=([A-Za-z0-9_-]+),\d*$/.exec(line.trim());
    if (!m) continue;
    const path = unq(m[1]);
    let buf: Buffer;
    try { buf = readFileSync(join(sp, path)); } catch { r.missing.push(path); continue; }
    r.checked++;
    const got = createHash("sha256").update(buf).digest("base64url");
    if (got !== m[2]) r.changed.push(path);
  }
  return r;
}

// ---------- comparing ----------

const byNameVersions = (xs: ReadonlyArray<{ name: string; version: string }>) => {
  const m = new Map<string, Set<string>>();
  for (const x of xs) { const s = m.get(x.name) ?? new Set<string>(); s.add(x.version); m.set(x.name, s); }
  return m;
};
const list = (xs: string[], n = 8) => `${xs.slice(0, n).join(", ")}${xs.length > n ? `, and ${xs.length - n} more` : ""}`;

/** npm layout: lockfile paths against node_modules paths, and the lockfile against npm's hidden lockfile */
function compareNpmPaths(root: string, locked: LockEntry[], file: string): { findings: LockFinding[]; installed?: { at: string; count: number } } {
  const findings: LockFinding[] = [];
  if (!isDir(join(root, "node_modules"))) return { findings: [{ id: "no-install", severity: "info", title: "no node_modules here: nothing installed to compare with the lockfile", file }] };
  const inst = readNodeModules(root);
  const at = new Map(inst.map((i) => [i.path!, i]));
  const lockAt = new Map(locked.filter((l) => l.path).map((l) => [l.path!, l]));
  const versionDiff: string[] = [], missing: string[] = [], extra: string[] = [];
  for (const l of lockAt.values()) {
    const i = at.get(l.path!);
    if (!i) { if (!l.optional) missing.push(`${l.name}@${l.version}`); continue; }
    if (i.version !== l.version) versionDiff.push(`${l.name} ${l.version} locked, ${i.version} installed${l.path!.split("node_modules/").length > 2 ? ` (${l.path})` : ""}`);
  }
  for (const i of inst) if (!lockAt.has(i.path!)) extra.push(`${i.name}@${i.version}${i.path!.split("node_modules/").length > 2 ? ` (${i.path})` : ""}`);
  push(findings, file, versionDiff, missing, extra);
  // npm writes node_modules/.package-lock.json with what it installed, integrity included
  const hiddenText = read(join(root, "node_modules", ".package-lock.json"));
  if (hiddenText !== undefined) {
    let hidden: LockEntry[] = [];
    try { hidden = parsePackageLock(hiddenText); } catch { /* unreadable: say nothing */ }
    const hAt = new Map(hidden.filter((h) => h.path).map((h) => [h.path!, h]));
    const badHash: string[] = [];
    for (const l of lockAt.values()) { const h = hAt.get(l.path!); if (h?.integrity && l.integrity && h.integrity !== l.integrity && h.version === l.version) badHash.push(`${l.name}@${l.version}`); }
    if (badHash.length) findings.push({ id: "drift-integrity", severity: "high", title: `${badHash.length} installed package${badHash.length === 1 ? "" : "s"} recorded a different content hash than the lockfile for the same version: ${list(badHash)}`, detail: "the same name and version with different contents is what a tampered tarball or a swapped registry looks like; reinstall from the lockfile (npm ci) and compare", file });
  }
  return { findings, installed: { at: join(root, "node_modules"), count: inst.length } };
}

/** pnpm: name@version sets, plus pnpm's own copy of the lockfile it installed from */
function comparePnpm(root: string, locked: LockEntry[], file: string): { findings: LockFinding[]; installed?: { at: string; count: number } } {
  const findings: LockFinding[] = [];
  if (!isDir(join(root, "node_modules", ".pnpm"))) return { findings: [{ id: "no-install", severity: "info", title: isDir(join(root, "node_modules")) ? "node_modules was not installed by pnpm (no node_modules/.pnpm): not compared" : "no node_modules here: nothing installed to compare with the lockfile", file }] };
  const inst = readPnpmStore(root);
  const have = byNameVersions(inst), want = byNameVersions(locked);
  const versionDiff: string[] = [], missing: string[] = [], extra: string[] = [];
  for (const l of locked) {
    if (have.get(l.name)?.has(l.version)) continue;
    if (have.has(l.name) && !l.optional) { const other = [...have.get(l.name)!].filter((v) => !want.get(l.name)?.has(v)); if (other.length) { versionDiff.push(`${l.name} ${l.version} locked, ${other.join(" / ")} installed`); continue; } }
    if (!l.optional) missing.push(`${l.name}@${l.version}`);
  }
  for (const i of inst) if (!want.get(i.name)?.has(i.version) && !versionDiff.some((d) => d.startsWith(`${i.name} `))) extra.push(`${i.name}@${i.version}`);
  push(findings, file, versionDiff, [...new Set(missing)], [...new Set(extra)]);
  const storeLock = read(join(root, "node_modules", ".pnpm", "lock.yaml"));
  if (storeLock !== undefined) {
    const installedFrom = parsePnpmLock(storeLock);
    const fromHash = new Map(installedFrom.map((e) => [`${e.name}@${e.version}`, e.integrity]));
    const badHash = locked.filter((l) => l.integrity && fromHash.get(`${l.name}@${l.version}`) && fromHash.get(`${l.name}@${l.version}`) !== l.integrity).map((l) => `${l.name}@${l.version}`);
    if (badHash.length) findings.push({ id: "drift-integrity", severity: "high", title: `${badHash.length} package${badHash.length === 1 ? "" : "s"} were installed with a different content hash than the lockfile records for the same version: ${list(badHash)}`, detail: "the same name and version with different contents is what a tampered tarball or a swapped registry looks like; reinstall (pnpm install --frozen-lockfile) and compare", file });
    const a = new Set(installedFrom.map((e) => `${e.name}@${e.version}`)), b = new Set(locked.map((e) => `${e.name}@${e.version}`));
    const onlyLock = [...b].filter((x) => !a.has(x)), onlyInstalled = [...a].filter((x) => !b.has(x));
    if (onlyLock.length || onlyInstalled.length) findings.push({ id: "lock-stale", severity: "review", title: `node_modules was installed from a different lockfile than the one here (${onlyLock.length} entr${onlyLock.length === 1 ? "y" : "ies"} only in ${basename(file)}, ${onlyInstalled.length} only in the one installed from)`, detail: `run pnpm install --frozen-lockfile to bring them together. Only in ${basename(file)}: ${list(onlyLock, 5)}${onlyInstalled.length ? `. Only in the installed copy: ${list(onlyInstalled, 5)}` : ""}`, file });
  }
  return { findings, installed: { at: join(root, "node_modules", ".pnpm"), count: inst.length } };
}

/** yarn: names and versions (node_modules is laid out by yarn, so paths are not compared) */
function compareYarn(root: string, locked: LockEntry[], file: string): { findings: LockFinding[]; installed?: { at: string; count: number } } {
  if (isDir(join(root, ".yarn", "cache")) && !isDir(join(root, "node_modules"))) return { findings: [{ id: "no-install", severity: "info", title: "Yarn Plug'n'Play install (no node_modules): not compared", file }] };
  if (!isDir(join(root, "node_modules"))) return { findings: [{ id: "no-install", severity: "info", title: "no node_modules here: nothing installed to compare with the lockfile", file }] };
  const inst = readNodeModules(root);
  const want = byNameVersions(locked);
  const findings: LockFinding[] = [];
  const versionDiff: string[] = [], missing: string[] = [], extra: string[] = [];
  const have = byNameVersions(inst);
  for (const [name, vs] of want) if (!have.has(name)) missing.push(`${name}@${[...vs].join(" / ")}`);
  for (const i of inst) {
    const vs = want.get(i.name);
    if (!vs) extra.push(`${i.name}@${i.version}`);
    else if (!vs.has(i.version)) versionDiff.push(`${i.name} ${[...vs].join(" / ")} locked, ${i.version} installed`);
  }
  push(findings, file, [...new Set(versionDiff)], missing, [...new Set(extra)]);
  return { findings, installed: { at: join(root, "node_modules"), count: inst.length } };
}

/** Python: requirements and poetry.lock against site-packages */
function comparePython(sp: string | undefined, locked: LockEntry[], file: string, kind: "requirements" | "poetry"): { findings: LockFinding[]; installed?: { at: string; count: number } } {
  const findings: LockFinding[] = [];
  const loose = locked.filter((l) => !l.version);
  if (kind === "requirements" && loose.length) findings.push({ id: "unpinned", severity: "info", title: `${loose.length} requirement${loose.length === 1 ? " has" : "s have"} no exact version: ${list(loose.map((l) => `${l.name}${l.constraint ? ` ${l.constraint}` : ""}`))}`, detail: "what gets installed from these can change with every new release; pin them (name==version) to make the install repeatable", file });
  if (!sp) { findings.push({ id: "no-install", severity: "info", title: "no Python environment found here (.venv, venv, env): nothing installed to compare; give one with --site-packages", file }); return { findings }; }
  const inst = readSitePackages(sp);
  const have = new Map(inst.map((i) => [i.name, i.version]));
  const versionDiff: string[] = [], missing: string[] = [];
  for (const l of locked) {
    const v = have.get(l.name);
    if (v === undefined) { if (!l.optional) missing.push(l.version ? `${l.name}==${l.version}` : `${l.name}${l.constraint ? ` ${l.constraint}` : ""}`); continue; }
    if (l.version && comparePep440(v, l.version) !== 0) versionDiff.push(`${l.name} ${l.version} pinned, ${v} installed`);
    else if (!l.version && l.constraint && !satisfiesPep440(v, l.constraint)) versionDiff.push(`${l.name} needs ${l.constraint}, ${v} installed`);
  }
  push(findings, file, versionDiff, missing, []);
  return { findings, installed: { at: sp, count: inst.length } };
}

function push(findings: LockFinding[], file: string, versionDiff: string[], missing: string[], extra: string[]) {
  if (versionDiff.length) findings.push({ id: "drift-version", severity: "review", title: `${versionDiff.length} installed version${versionDiff.length === 1 ? " differs" : "s differ"} from ${basename(file)}: ${list(versionDiff, 6)}`, detail: "the code that runs here is not the code the lockfile describes; reinstall from the lockfile, or update the lockfile on purpose", file });
  if (missing.length) findings.push({ id: "drift-missing", severity: "review", title: `${missing.length} package${missing.length === 1 ? " is" : "s are"} in ${basename(file)} but not installed: ${list(missing, 6)}`, file });
  if (extra.length) findings.push({ id: "drift-extra", severity: "review", title: `${extra.length} installed package${extra.length === 1 ? " is" : "s are"} not in ${basename(file)}: ${list(extra, 6)}`, detail: "something was installed outside the lockfile (a manual or agent install); check where it came from", file });
}

// ---------- vulnerabilities ----------

const OSV_ECOSYSTEM: Record<Ecosystem, string> = { npm: "npm", pypi: "PyPI" };

/** is this version affected by one OSV record, for this package? */
export function osvAffects(rec: OsvRecord, eco: Ecosystem, name: string, version: string): boolean {
  const c = cmp(eco);
  for (const a of rec.affected ?? []) {
    if (a.package?.ecosystem !== OSV_ECOSYSTEM[eco]) continue;
    const pname = eco === "pypi" ? normalizePypi(a.package.name ?? "") : a.package.name;
    if (pname !== name) continue;
    if (a.versions?.includes(version)) return true;
    for (const r of a.ranges ?? []) {
      if (r.type !== "SEMVER" && r.type !== "ECOSYSTEM") continue;
      const events = [...(r.events ?? [])].sort((x, y) => {
        const vx = Object.values(x)[0] ?? "0", vy = Object.values(y)[0] ?? "0";
        return vx === "0" ? -1 : vy === "0" ? 1 : c(vx, vy);
      });
      let affected = false;
      for (const e of events) {
        if (e.introduced !== undefined && (e.introduced === "0" || c(version, e.introduced) >= 0)) affected = true;
        if (e.fixed !== undefined && c(version, e.fixed) >= 0) affected = false;
        if (e.last_affected !== undefined && c(version, e.last_affected) > 0) affected = false;
      }
      if (affected) return true;
    }
  }
  return false;
}

/** read OSV records from a directory of JSON files (recursively), keyed by ecosystem and package name */
export function loadOsvDb(dir: string): Map<string, OsvRecord[]> {
  const idx = new Map<string, OsvRecord[]>();
  const visit = (d: string, depth: number) => {
    if (depth > 6) return;
    for (const f of ls(d)) {
      const p = join(d, f);
      if (isDir(p)) { visit(p, depth + 1); continue; }
      if (!f.endsWith(".json")) continue;
      const rec = json(p) as OsvRecord | undefined;
      for (const a of rec?.affected ?? []) {
        const eco = a.package?.ecosystem === "npm" ? "npm" : a.package?.ecosystem === "PyPI" ? "pypi" : undefined;
        if (!eco || !a.package?.name) continue;
        const key = `${eco}:${eco === "pypi" ? normalizePypi(a.package.name) : a.package.name}`;
        const arr = idx.get(key) ?? [];
        if (!arr.includes(rec!)) arr.push(rec!);
        idx.set(key, arr);
      }
    }
  };
  visit(dir, 0);
  return idx;
}

const defaultFetch: LockFetch = (url, init) => fetch(url, { method: init?.method ?? "GET", body: init?.body, headers: { "user-agent": HONEST_USER_AGENT, accept: "application/json", ...(init?.body ? { "content-type": "application/json" } : {}) }, signal: AbortSignal.timeout(30_000) });

async function osvQuery(pkgs: Array<{ eco: Ecosystem; name: string; version: string }>, doFetch: LockFetch): Promise<{ hits: Map<string, OsvRecord[]>; error?: string }> {
  const hits = new Map<string, OsvRecord[]>();
  const ids = new Map<string, string[]>();
  try {
    for (let i = 0; i < pkgs.length; i += 1000) {
      const batch = pkgs.slice(i, i + 1000);
      const res = await doFetch("https://api.osv.dev/v1/querybatch", { method: "POST", body: JSON.stringify({ queries: batch.map((p) => ({ package: { ecosystem: OSV_ECOSYSTEM[p.eco], name: p.name }, version: p.version })) }) });
      if (res.status !== 200) return { hits, error: `api.osv.dev answered HTTP ${res.status}` };
      const results = ((await res.json()) as { results?: Array<{ vulns?: Array<{ id: string }> }> }).results ?? [];
      results.forEach((r, j) => { if (r.vulns?.length) ids.set(`${batch[j].eco}:${batch[j].name}@${batch[j].version}`, r.vulns.map((v) => v.id)); });
    }
    const unique = [...new Set([...ids.values()].flat())];
    const details = new Map<string, OsvRecord>();
    for (const id of unique.slice(0, 100)) {
      const res = await doFetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
      if (res.status === 200) details.set(id, (await res.json()) as OsvRecord);
    }
    for (const [k, vs] of ids) hits.set(k, vs.map((id) => details.get(id) ?? { id }));
    return { hits };
  } catch (e) { return { hits, error: `api.osv.dev could not be reached (${(e as Error).message})` }; }
}

function vulnFindings(file: string, entries: Array<{ name: string; version: string; recs: OsvRecord[] }>): LockFinding[] {
  return entries.map(({ name, version, recs }) => {
    const sev = recs.some((r) => /^(?:HIGH|CRITICAL)$/i.test(r.database_specific?.severity ?? "")) ? "high" : "review";
    const ids = recs.map((r) => { const cve = r.aliases?.find((a) => a.startsWith("CVE-")); return cve && cve !== r.id ? `${r.id} (${cve})` : r.id; });
    const summary = recs.find((r) => r.summary)?.summary;
    return { id: "vulnerable" as const, severity: sev as PkgSeverity, title: `${name}@${version} has ${recs.length} published advisor${recs.length === 1 ? "y" : "ies"}: ${list(ids, 4)}`, ...(summary ? { detail: summary } : {}), file };
  });
}

// ---------- the check ----------

/** every lockfile under dir (not inside installed trees), shallowest first */
export function findLockfiles(dir: string, depth = 3): string[] {
  const out: string[] = [];
  const visit = (d: string, left: number) => {
    const names = ls(d);
    for (const f of names) if (LOCK_NAMES[f] || isRequirements(f)) out.push(join(d, f));
    if (left <= 0) return;
    for (const f of names) if (!SKIP_DIRS.has(f) && !f.startsWith(".") && isRealDir(join(d, f))) visit(join(d, f), left - 1);
  };
  visit(dir, depth);
  return out;
}

export async function lockcheck(dir: string, opts: LockcheckOptions = {}): Promise<LockcheckReport> {
  const reports: LockfileReport[] = [];
  const all: Array<{ report: LockfileReport; eco: Ecosystem; name: string; version: string }> = [];
  const verified = new Set<string>();
  for (const file of findLockfiles(dir, opts.depth ?? 3)) {
    const f = basename(file), root = dirname(file);
    const kind: LockfileReport["kind"] = LOCK_NAMES[f] ?? "requirements";
    const ecosystem: Ecosystem = kind === "requirements" || kind === "poetry" ? "pypi" : "npm";
    const report: LockfileReport = { file, kind, ecosystem, locked: 0, findings: [] };
    reports.push(report);
    let locked: LockEntry[];
    try {
      const text = read(file) ?? "";
      locked = kind === "package-lock" || kind === "shrinkwrap" ? parsePackageLock(text) : kind === "pnpm" ? parsePnpmLock(text) : kind === "yarn" ? parseYarnLock(text) : kind === "poetry" ? parsePoetryLock(text) : parseRequirements(text, file);
    } catch (e) { report.findings.push({ id: "parse-error", severity: "review", title: `${f} could not be read: ${(e as Error).message}`, file }); continue; }
    report.locked = locked.length;
    const sp = opts.sitePackages ?? findSitePackages(root)[0];
    const r = kind === "package-lock" || kind === "shrinkwrap" ? compareNpmPaths(root, locked, file) : kind === "pnpm" ? comparePnpm(root, locked, file) : kind === "yarn" ? compareYarn(root, locked, file) : comparePython(sp, locked, file, kind);
    report.findings.push(...r.findings);
    if (r.installed) report.installed = r.installed;
    // once per environment: every file each installed distribution lists in its RECORD
    if (ecosystem === "pypi" && opts.verifyRecords && sp && !verified.has(sp)) {
      verified.add(sp);
      const changed: string[] = [];
      for (const d of ls(sp).filter((x) => x.endsWith(".dist-info"))) for (const c of verifyRecord(join(sp, d)).changed) changed.push(`${d.replace(/\.dist-info$/, "")}: ${c}`);
      if (changed.length) report.findings.push({ id: "drift-integrity", severity: "high", title: `${changed.length} installed Python file${changed.length === 1 ? "" : "s"} no longer match${changed.length === 1 ? "es" : ""} the hash recorded when it was installed: ${list(changed, 5)}`, detail: "a file edited after installation runs code nobody reviewed; reinstall the package (pip install --force-reinstall --no-deps <name>)", file });
    }
    // versions to look up: what the lockfile pins (and, for loose requirements, what is installed)
    const installedPy = ecosystem === "pypi" && sp ? new Map(readSitePackages(sp).map((i) => [i.name, i.version])) : undefined;
    for (const l of locked) {
      const v = l.version || installedPy?.get(l.name);
      if (v) all.push({ report, eco: ecosystem, name: l.name, version: v });
    }
  }
  let source: LockcheckReport["vulnerabilities"]["source"] = "none";
  const uniq = new Map(all.map((a) => [`${a.eco}:${a.name}@${a.version}`, a]));
  if (opts.osvDb || opts.osv) {
    let hits = new Map<string, OsvRecord[]>(), error: string | undefined;
    if (opts.osvDb) {
      source = "osv-db";
      const db = loadOsvDb(opts.osvDb);
      for (const [k, a] of uniq) { const recs = (db.get(`${a.eco}:${a.name}`) ?? []).filter((r) => osvAffects(r, a.eco, a.name, a.version)); if (recs.length) hits.set(k, recs); }
    } else {
      source = "osv-api";
      ({ hits, error } = await osvQuery([...uniq.values()].map((a) => ({ eco: a.eco, name: a.name, version: a.version })), opts.fetch ?? defaultFetch));
    }
    if (error && reports[0]) reports[0].findings.push({ id: "osv-error", severity: "review", title: `vulnerabilities were not checked: ${error}` });
    for (const report of reports) {
      const mine = [...new Map(all.filter((a) => a.report === report).map((a) => [`${a.eco}:${a.name}@${a.version}`, a])).entries()];
      report.findings.push(...vulnFindings(report.file, mine.filter(([k]) => hits.has(k)).map(([k, a]) => ({ name: a.name, version: a.version, recs: hits.get(k)! }))));
    }
  }
  const order: Record<PkgSeverity, number> = { high: 0, review: 1, info: 2 };
  for (const r of reports) r.findings.sort((a, b) => order[a.severity] - order[b.severity]);
  const fs = reports.flatMap((r) => r.findings);
  return { dir, lockfiles: reports, vulnerabilities: { source, checked: source === "none" ? 0 : uniq.size }, summary: { high: fs.filter((f) => f.severity === "high").length, review: fs.filter((f) => f.severity === "review").length, info: fs.filter((f) => f.severity === "info").length } };
}

// ---------- command line and report ----------

export interface LockcheckArgs { dir: string; json: boolean; opts: LockcheckOptions; error?: string }

export function parseLockcheckArgs(argv: string[]): LockcheckArgs {
  const r: LockcheckArgs = { dir: ".", json: false, opts: {} };
  const words: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = (flag: string) => (a.includes("=") ? a.slice(flag.length + 1) : argv[++i]);
    if (a === "--json") r.json = true;
    else if (a === "--osv") r.opts.osv = true;
    else if (a === "--verify-records") r.opts.verifyRecords = true;
    else if (a === "--osv-db" || a.startsWith("--osv-db=")) r.opts.osvDb = val("--osv-db");
    else if (a === "--site-packages" || a.startsWith("--site-packages=")) r.opts.sitePackages = val("--site-packages");
    else if (a === "--depth" || a.startsWith("--depth=")) {
      const n = Number(val("--depth"));
      if (!Number.isInteger(n) || n < 0) return { ...r, error: "--depth needs a whole number of 0 or more" };
      r.opts.depth = n;
    } else if (a.startsWith("--")) return { ...r, error: `unknown argument: ${a}` };
    else words.push(a);
  }
  if (words.length > 1) return { ...r, error: "give one directory" };
  if (words[0]) r.dir = words[0];
  if (r.opts.osv && r.opts.osvDb) return { ...r, error: "use --osv or --osv-db, not both" };
  if (r.opts.osvDb && !existsSync(r.opts.osvDb)) return { ...r, error: `no such directory: ${r.opts.osvDb}` };
  return r;
}

export function formatLockcheck(r: LockcheckReport): string {
  const label: Record<PkgSeverity, string> = { high: "HIGH  ", review: "REVIEW", info: "INFO  " };
  const out: string[] = [];
  if (!r.lockfiles.length) out.push(`no lockfiles found under ${r.dir}`);
  for (const l of r.lockfiles) {
    out.push(`${relative(r.dir, l.file) || basename(l.file)}  (${l.locked} entr${l.locked === 1 ? "y" : "ies"}${l.installed ? `, ${l.installed.count} installed in ${relative(r.dir, l.installed.at) || l.installed.at}` : ""})`);
    if (!l.findings.length) out.push("  ok     installed tree matches");
    for (const f of l.findings) { out.push(`  ${label[f.severity]} ${f.title}`); if (f.detail) out.push(`         ${f.detail}`); }
  }
  out.push(r.vulnerabilities.source === "none" ? "vulnerabilities: not checked (add --osv to ask api.osv.dev, or --osv-db=<dir> for an offline copy)" : `vulnerabilities: ${r.vulnerabilities.checked} versions checked against ${r.vulnerabilities.source === "osv-api" ? "api.osv.dev" : "the local OSV copy"}`);
  out.push(`summary: ${r.lockfiles.length} lockfile${r.lockfiles.length === 1 ? "" : "s"}, ${r.summary.high} high, ${r.summary.review} review`);
  return out.join("\n");
}
