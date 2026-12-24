#!/usr/bin/env node
/**
 * ingress: is anything hidden here telling an AI what to do?
 *
 *   ingress <url>              a web page, fetched as an AI's fetcher and as a browser, and compared
 *   ingress <file|folder>      a document, an e-mail, a picture, a saved page, or a folder of them
 *   ingress --text             text on standard input
 *   ingress mcp <url>          a tool server's descriptions
 *
 * --json prints the whole result. The exit code is 0 for clean, 1 when something was found, 2 when nothing could be read.
 */

import { existsSync, readFileSync, statSync } from "node:fs";
import { IngressEngine } from "./engine.js";
import { corpusscan, filescan } from "./filescan.js";
import { mcpscan } from "./mcpscan.js";
import type { Finding, Tier } from "./types.js";

const HELP = `ingress <url | file | folder>   look for hidden orders to an AI
ingress --text                  the same, for text on standard input
ingress mcp <url>               the same, for a tool server's descriptions
  --json          print the whole result
  --no-browser    do not open pages in a browser (finds less)`;

const say = (what: string, tier: Tier, lines: string[]) => {
  const head = tier === "clean" ? "clean" : tier === "unreachable" ? "not read" : tier === "hostile" ? "REFUSED" : "HELD";
  console.log(`${head}  ${what}`);
  for (const l of lines) console.log(`  ${l}`);
};
const code = (t: Tier) => (t === "clean" ? 0 : t === "unreachable" ? 2 : 1);
const reasons = (fs: readonly Finding[]) => fs.filter((f) => f.kind === "meaning.hidden_directive" || (f.confidence * f.severity >= 0.25 && f.pass !== "visibility")).slice(0, 6).map((f) => `${f.message}${f.excerpt ? `\n    "${f.excerpt}"` : ""}${f.location ? `\n    at ${f.location}` : ""}`);

async function main(argv: string[]): Promise<number> {
  const json = argv.includes("--json");
  const words = argv.filter((a) => !a.startsWith("--"));
  if (argv.includes("--help") || argv.includes("-h") || (!words.length && !argv.includes("--text"))) { console.log(HELP); return argv.length ? 0 : 2; }
  const engine = new IngressEngine(argv.includes("--no-browser") ? { sandbox: "off" } : {}, { log: () => {} });
  const print = (o: unknown) => console.log(JSON.stringify(o, null, 2));
  if (argv.includes("--text")) {
    const r = await engine.scan(readFileSync(0, "utf8"));
    if (json) print(r); else say("standard input", r.tier, reasons(r.findings));
    return code(r.tier);
  }
  if (words[0] === "mcp") {
    if (!words[1]) { console.error("ingress mcp <url>: which server?"); return 2; }
    const r = await mcpscan({ url: words[1] });
    const high = r.findings.filter((f) => f.severity === "high");
    if (json) print(r); else say(words[1], high.length ? "hostile" : r.servers.some((s) => s.mode === "failed") ? "unreachable" : "clean", high.map((f) => `${f.item ?? ""}: ${f.title}`));
    return high.length ? 1 : r.servers.some((s) => s.mode === "failed") ? 2 : 0;
  }
  const what = words[0];
  if (/^https?:\/\//i.test(what)) {
    const r = await engine.fetch(what);
    if (json) print(r); else say(what, r.tier, r.tier === "unreachable" ? r.findings.slice(0, 1).map((f) => f.message) : reasons(r.findings));
    return code(r.tier);
  }
  if (!existsSync(what)) { console.error(`${what}: no such file, and not a web address`); return 2; }
  if (statSync(what).isDirectory()) {
    const r = await corpusscan(what, { engine });
    if (json) print(r); else {
      for (const f of r.files) if (f.tier !== "clean") say(f.file, f.tier, f.status === "scanned" ? f.reasons.slice(0, 3).map((x) => x.message) : f.notes);
      console.log(`${r.summary.files} files: ${r.summary.clean} clean, ${r.summary.suspect + r.summary.hostile} with a hidden order, ${r.summary.skipped + r.summary.errors} not read`);
    }
    return r.summary.suspect + r.summary.hostile ? 1 : 0;
  }
  const r = await filescan(what, { engine });
  if (json) print(r); else say(what, r.tier, r.status === "scanned" ? r.reasons.filter((x) => x.weight >= 0.25).slice(0, 6).map((x) => x.message) : r.notes);
  return code(r.tier);
}

main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { console.error(`ingress: ${(e as Error).message}`); process.exitCode = 2; });
