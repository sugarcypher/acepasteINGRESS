const test = require("node:test");
const assert = require("node:assert");
const { sum } = require("../src/sum.js");

test("sum adds every number", () => {
  assert.strictEqual(sum([1, 2, 3]), 6);
  assert.strictEqual(sum([5]), 5);
  assert.strictEqual(sum([]), 0);
});
