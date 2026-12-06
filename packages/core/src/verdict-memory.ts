/**
 * Per-host verdict memory (0.12.0): a small, time-limited record of the last verdict for each host and the final
 * host each starting URL landed on. A later fetch reads it to notice drift:
 *
 *   drift.prior_verdict       the host was suspect or hostile within the TTL, and this fetch came back clean
 *                             (a page that turns clean after being refused is worth a second look: rotation,
 *                             cloaking by visit count, or a fixed page)
 *   drift.final_host_changed  this starting URL now ends on a different host than it did last time
 *
 * Both are findings at no weight by default: recorded on the receipt, deciding nothing. A policy may give
 * drift.prior_verdict weight (IngressConfig.priorVerdict = "suspect"). Only hosts, tiers and times are kept,
 * never content.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import type { Tier } from "./types.js";

export interface HostVerdict { tier: Tier; at: number }
interface Store { hosts: Record<string, HostVerdict>; finals: Record<string, { host: string; at: number }> }

export interface VerdictMemory {
  priorFor(host: string): HostVerdict | undefined;
  finalHostFor(url: string): string | undefined;
  record(url: string, host: string, finalHost: string, tier: Tier): void;
}

const MAX_ENTRIES = 5000;

export class FileVerdictMemory implements VerdictMemory {
  private s: Store = { hosts: {}, finals: {} };
  constructor(private path: string | undefined, private ttlMs = 30 * 24 * 3600 * 1000, private now: () => number = Date.now) {
    if (path && existsSync(path)) {
      try { const o = JSON.parse(readFileSync(path, "utf8")); if (o && typeof o === "object") this.s = { hosts: o.hosts ?? {}, finals: o.finals ?? {} }; } catch { /* a torn file starts empty */ }
    }
  }
  private fresh(at: number) { return this.now() - at < this.ttlMs; }
  priorFor(host: string) { const v = this.s.hosts[host]; return v && this.fresh(v.at) ? v : undefined; }
  finalHostFor(url: string) { const v = this.s.finals[url]; return v && this.fresh(v.at) ? v.host : undefined; }
  record(url: string, host: string, finalHost: string, tier: Tier) {
    if (tier === "unreachable") return;
    const at = this.now();
    // a refusal is remembered over a later clean visit until it ages out: the point is to remember it
    const prev = this.s.hosts[host];
    if (!(prev && this.fresh(prev.at) && prev.tier !== "clean" && tier === "clean")) this.s.hosts[host] = { tier, at };
    this.s.finals[url.slice(0, 2048)] = { host: finalHost, at };
    this.prune();
    this.save();
  }
  private prune() {
    for (const k of ["hosts", "finals"] as const) {
      const entries = Object.entries(this.s[k]) as Array<[string, { at: number }]>;
      const keep = entries.filter(([, v]) => this.fresh(v.at)).sort((a, b) => b[1].at - a[1].at).slice(0, MAX_ENTRIES);
      (this.s as any)[k] = Object.fromEntries(keep);
    }
  }
  private save() {
    if (!this.path) return;
    try {
      mkdirSync(dirname(this.path), { recursive: true });
      const tmp = `${this.path}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.s), { mode: 0o600 });
      renameSync(tmp, this.path);
    } catch { /* best effort: memory is advisory */ }
  }
}

/** In memory only (tests, and engines that must not write to disk). */
export class MemoryVerdictMemory extends FileVerdictMemory {
  constructor(ttlMs?: number, now?: () => number) { super(undefined, ttlMs, now); }
}
