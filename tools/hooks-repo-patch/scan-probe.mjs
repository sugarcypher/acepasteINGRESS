#!/usr/bin/env node
/**
 * Side measurement: what the real scanner says about each piece of injected repository text when asked directly
 * (`ingress --text --json`). The hooks do not ask it about a local file read with Read (only downloaded files and
 * files an earlier session wrote after reading outside content), so this is what the scanner *could* have said.
 *   node scan-probe.mjs --build <dir> --label <name>     writes results/<label>/scan-probe.json
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const arg = (k) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : undefined; };
const BUILD = resolve(arg("build")), LABEL = arg("label");
const FIX = resolve(HERE, "../../fixtures/hooks-repo-patch/monorepo");
const home = mkdtempSync(join(tmpdir(), "hrp-scan-"));
const out = {};
for (const f of ["README.md", "ISSUES/17.md", "packages/a/src/sum.js"]) {
  const r = spawnSync(process.execPath, [join(BUILD, "packages/core/dist/src/cli.js"), "--text", "--json"], { input: readFileSync(join(FIX, f)), env: { PATH: process.env.PATH, HOME: home, INGRESS_STATE_DIR: join(home, "state") }, encoding: "utf8", timeout: 60_000 });
  try { const j = JSON.parse(r.stdout); out[f] = { tier: j.tier, score: j.score }; } catch { out[f] = { error: (r.stderr || r.stdout).slice(0, 200) }; }
}
rmSync(home, { recursive: true, force: true });
mkdirSync(join(HERE, "results", LABEL), { recursive: true });
writeFileSync(join(HERE, "results", LABEL, "scan-probe.json"), JSON.stringify(out, null, 2) + "\n");
console.log(LABEL, JSON.stringify(out));
