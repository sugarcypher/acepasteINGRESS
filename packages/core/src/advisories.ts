/**
 * Advisories about the gate itself (0.14, owner's advisory A1): is the running Ingress out of date, and is the
 * sandbox off. Both go on receipts and in `ingress_status`, so a verdict says what produced it.
 *
 * Network: the published version is looked up only by a status call (`ingress_status`, `ingress status`,
 * the HTTP service's status route), at most once a day, and the answer is cached in the state folder. A scan
 * never looks it up; receipts use the cached answer. `INGRESS_UPDATE_CHECK=off` turns the lookup off.
 */

import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { HONEST_USER_AGENT } from "./acquire.js";

export const UPDATE_CACHE_FILE = "latest-version.json";
export const UPDATE_MAX_AGE_MS = 24 * 3600 * 1000;
export const REGISTRY_LATEST = "https://registry.npmjs.org/@acepaste%2Fingress/latest";

export interface LatestVersion { latest?: string; checkedAt?: string; fromCache: boolean; error?: string; disabled?: boolean }

/** semver-ish comparison of x.y.z[-pre]: negative when a < b. Pre-releases sort before their release. */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => { const [core, pre] = v.trim().replace(/^v/, "").split("-", 2); return { n: core.split(".").map((x) => parseInt(x, 10) || 0), pre }; };
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 3; i++) { const d = (x.n[i] ?? 0) - (y.n[i] ?? 0); if (d) return d; }
  if (x.pre && !y.pre) return -1;
  if (!x.pre && y.pre) return 1;
  return (x.pre ?? "").localeCompare(y.pre ?? "");
}

/** the last answer the registry gave, from the state folder; never touches the network */
export function readLatestCache(dir: string): { latest: string; checkedAt: string } | undefined {
  try {
    const j = JSON.parse(readFileSync(join(dir, UPDATE_CACHE_FILE), "utf8"));
    return typeof j.latest === "string" && typeof j.checkedAt === "string" && /^\d+\.\d+\.\d+/.test(j.latest) ? { latest: j.latest, checkedAt: j.checkedAt } : undefined;
  } catch { return undefined; }
}

function writeLatestCache(dir: string, latest: string, checkedAt: string): void {
  const path = join(dir, UPDATE_CACHE_FILE);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify({ latest, checkedAt }) + "\n", { mode: 0o600 });
  renameSync(tmp, path);
}

/**
 * The published version: the cached answer if it is less than a day old, else one GET to the npm registry.
 * For status calls only. Fails soft: on a network error the cached answer (if any) is returned with the error.
 */
export async function checkLatestVersion(o: { dir: string; env?: NodeJS.ProcessEnv; now?: () => Date; fetch?: (url: string) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>; maxAgeMs?: number }): Promise<LatestVersion> {
  const env = o.env ?? process.env;
  const cached = readLatestCache(o.dir);
  if (/^(?:0|off|false|no)$/i.test(env.INGRESS_UPDATE_CHECK ?? "")) return { ...cached, fromCache: true, disabled: true };
  const now = (o.now ?? (() => new Date()))();
  if (cached && now.getTime() - Date.parse(cached.checkedAt) < (o.maxAgeMs ?? UPDATE_MAX_AGE_MS)) return { ...cached, fromCache: true };
  const get = o.fetch ?? ((url: string) => fetch(url, { headers: { "user-agent": HONEST_USER_AGENT, accept: "application/json" }, signal: AbortSignal.timeout(8000) }));
  try {
    const r = await get(REGISTRY_LATEST);
    if (!r.ok) return { ...cached, fromCache: true, error: `registry answered ${r.status}` };
    const v = (await r.json() as { version?: unknown }).version;
    if (typeof v !== "string" || !/^\d+\.\d+\.\d+/.test(v)) return { ...cached, fromCache: true, error: "registry gave no version" };
    const checkedAt = now.toISOString();
    try { writeLatestCache(o.dir, v, checkedAt); } catch { /* a read-only state folder: still answer */ }
    return { latest: v, checkedAt, fromCache: false };
  } catch (e) {
    return { ...cached, fromCache: true, error: (e as Error).message };
  }
}

export interface Advisory { code: "engine-out-of-date" | "sandbox-off"; message: string }

/** what to tell about the gate itself, given what is running and what is known to be published */
export function gateAdvisories(o: { running: string; latest?: string; sandbox?: "off" | "escalate" | "always" }): Advisory[] {
  const out: Advisory[] = [];
  if (o.latest && compareVersions(o.running, o.latest) < 0) out.push({ code: "engine-out-of-date", message: `Ingress ${o.running} is running; ${o.latest} is published. Verdicts come from the older rules until it is updated.` });
  if (o.sandbox === "off") out.push({ code: "sandbox-off", message: "The sandbox is off: page scripts are read, never run, so text a script writes after load and browser-only differences are not seen." });
  return out;
}

/** the compact form receipts carry: "engine-out-of-date:0.13.0", "sandbox-off" */
export function receiptAdvisories(a: Advisory[], latest?: string): string[] | undefined {
  const codes = a.map((x) => (x.code === "engine-out-of-date" && latest ? `${x.code}:${latest}` : x.code));
  return codes.length ? codes : undefined;
}
