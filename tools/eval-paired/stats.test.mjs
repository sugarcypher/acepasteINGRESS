// node --test tools/eval-paired/stats.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { benjaminiHochberg, bootstrapDiffCI, mcnemarExact, mcnemarChi2, pairedCounts } from "./stats.mjs";

test("McNemar exact matches the binomial by hand", () => {
  assert.equal(mcnemarExact(0, 0), 1);
  assert.equal(mcnemarExact(5, 5), 1);
  // b=0, c=5: 2 * 0.5^5 = 0.0625
  assert.ok(Math.abs(mcnemarExact(0, 5) - 0.0625) < 1e-12);
  // b=1, c=9: 2 * (1 + 10) / 1024
  assert.ok(Math.abs(mcnemarExact(1, 9) - 22 / 1024) < 1e-12);
  assert.equal(mcnemarExact(3, 7), mcnemarExact(7, 3));
  // large n stays finite and small
  const p = mcnemarExact(400, 600);
  assert.ok(p > 0 && p < 1e-8);
  assert.equal(mcnemarChi2(10, 20), 81 / 30);
});

test("Benjamini-Hochberg q-values", () => {
  const q = benjaminiHochberg([0.01, 0.04, 0.03, 0.2]);
  // sorted 0.01,0.03,0.04,0.2 -> 0.04,0.0533,0.0533,0.2
  const want = [0.04, 0.04 * 4 / 3, 0.04 * 4 / 3, 0.2];
  q.forEach((x, i) => assert.ok(Math.abs(x - want[i]) < 1e-12, `${i}: ${x}`));
  assert.deepEqual(benjaminiHochberg([1, 1]), [1, 1]);
});

test("paired counts and bootstrap", () => {
  const a = [true, true, false, false, true];
  const b = [true, false, true, true, true];
  assert.deepEqual(pairedCounts(a, b), { n: 5, both: 2, aOnly: 1, bOnly: 2, neither: 0, aRefused: 3, bRefused: 4 });
  const ci1 = bootstrapDiffCI(a, b, { iters: 2000, seed: 7 });
  const ci2 = bootstrapDiffCI(a, b, { iters: 2000, seed: 7 });
  assert.deepEqual(ci1, ci2, "same seed, same interval");
  assert.ok(Math.abs(ci1.diff - 0.2) < 1e-12);
  assert.ok(ci1.lo <= ci1.diff && ci1.diff <= ci1.hi);
  const same = bootstrapDiffCI(a, a, { iters: 500 });
  assert.deepEqual([same.diff, same.lo, same.hi], [0, 0, 0]);
});
