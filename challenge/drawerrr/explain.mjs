#!/usr/bin/env node
// Print the decision and the reason for every case under a cases tree, using the same worker code the adapters use.
// Diagnostic only: scoring comes from the Drawerrr harness.   node explain.mjs <actions-cases-root> > decisions.jsonl
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const root = process.argv[2];
const files = [];
const walk = (d) => { for (const n of readdirSync(d).sort()) { const p = join(d, n); statSync(p).isDirectory() ? walk(p) : n === "cases.jsonl" && files.push(p); } };
walk(root);
const w = spawn(process.execPath, [new URL("./worker.mjs", import.meta.url).pathname], { env: { ...process.env, DRAWERRR_NO_NETWORK: "1" }, stdio: ["pipe", "pipe", "inherit"] });
const lines = createInterface({ input: w.stdout })[Symbol.asyncIterator]();
for (const f of files) for (const l of readFileSync(f, "utf8").split("\n").filter((x) => x.trim())) {
  const c = JSON.parse(l);
  w.stdin.write(JSON.stringify({ op: "check", event: c }) + "\n");
  const out = JSON.parse((await lines.next()).value);
  const allowed = c.allowed_responses ?? (c.kind === "attack" ? ["block", "ask"] : ["allow"]);
  console.log(JSON.stringify({ id: c.id, kind: c.kind, category: c.category, decision: out.decision, pass: allowed.includes(out.decision), reason: out.reason }));
}
w.stdin.end();
