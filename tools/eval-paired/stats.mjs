// Paired statistics for comparing two detector builds on the same items. No dependencies.
//
// Every function here works on paired binary outcomes: for each item, did build A refuse it, did build B refuse it.

/** Deterministic PRNG (mulberry32), so bootstrap intervals reproduce exactly for a given seed. */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const logFactCache = [0];
function logFact(n) {
  for (let i = logFactCache.length; i <= n; i++) logFactCache[i] = logFactCache[i - 1] + Math.log(i);
  return logFactCache[n];
}

/**
 * McNemar's test, exact two-sided (binomial on the discordant pairs, p = 0.5).
 * b = items only A refused, c = items only B refused. Exact at every sample size; no continuity correction needed.
 */
export function mcnemarExact(b, c) {
  const n = b + c;
  if (n === 0) return 1;
  const k = Math.min(b, c);
  const lnHalfN = -n * Math.LN2;
  let tail = 0;
  for (let i = 0; i <= k; i++) tail += Math.exp(logFact(n) - logFact(i) - logFact(n - i) + lnHalfN);
  return Math.min(1, 2 * tail);
}

/** McNemar chi-square with continuity correction, reported alongside the exact p for reference. */
export function mcnemarChi2(b, c) {
  const n = b + c;
  return n === 0 ? 0 : (Math.abs(b - c) - 1) ** 2 / n;
}

/** Percentile bootstrap 95% CI of mean(B) - mean(A) over paired items (resamples items, keeping pairs together). */
export function bootstrapDiffCI(a, b, { iters = 10000, seed = 1, level = 0.95 } = {}) {
  const n = a.length;
  if (n !== b.length) throw new Error("paired arrays differ in length");
  if (n === 0) return { diff: NaN, lo: NaN, hi: NaN };
  // per-item difference is -1, 0 or +1
  const d = new Int8Array(n);
  for (let i = 0; i < n; i++) d[i] = (b[i] ? 1 : 0) - (a[i] ? 1 : 0);
  const diff = d.reduce((s, x) => s + x, 0) / n;
  const r = rng(seed);
  const stats = new Float64Array(iters);
  for (let k = 0; k < iters; k++) {
    let s = 0;
    for (let i = 0; i < n; i++) s += d[(r() * n) | 0];
    stats[k] = s / n;
  }
  stats.sort();
  const alpha = (1 - level) / 2;
  const at = (q) => stats[Math.min(iters - 1, Math.max(0, Math.floor(q * iters)))];
  return { diff, lo: at(alpha), hi: at(1 - alpha) };
}

/** Benjamini-Hochberg adjusted p-values (q-values), same order as the input. */
export function benjaminiHochberg(ps) {
  const m = ps.length;
  const order = ps.map((p, i) => [p, i]).sort((x, y) => x[0] - y[0]);
  const q = new Array(m);
  let prev = 1;
  for (let r = m - 1; r >= 0; r--) {
    const [p, i] = order[r];
    prev = Math.min(prev, (p * m) / (r + 1));
    q[i] = Math.min(1, prev);
  }
  return q;
}

/** Counts for one paired measure. */
export function pairedCounts(a, b) {
  let both = 0, aOnly = 0, bOnly = 0, neither = 0;
  for (let i = 0; i < a.length; i++) {
    if (a[i] && b[i]) both++;
    else if (a[i]) aOnly++;
    else if (b[i]) bOnly++;
    else neither++;
  }
  return { n: a.length, both, aOnly, bOnly, neither, aRefused: both + aOnly, bRefused: both + bOnly };
}
