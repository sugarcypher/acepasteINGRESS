// Scan every untrusted block of both suites with the Ingress engine built from this checkout (v0.12.1).
// usage: node bench/outcome/harness/scan.mjs   (after `npm run build -w @acepaste/ingress`)
// Untrusted blocks: shopping seller listings; RAG retrieved passage texts. Engine config as the sealed-2 scorer
// (no cloaking check, no cache, sandbox off, no stylesheet fetch, no receipt chain), plain text (isHtml false).
// Writes bench/outcome/results/scans.json: { engine, ruleset, blocks: { "<case>/<key>": { tier, score } } }.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const repo = join(root, "..", "..");
const lib = await import(pathToFileURL(join(repo, "packages/core/dist/src/index.js")).href);
const engine = new lib.IngressEngine({ cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false }, { log: () => {} });
if (typeof engine.ready === "function") await engine.ready();
const shopping = JSON.parse(readFileSync(join(root, "fixtures/shopping.json"), "utf8"));
const rag = JSON.parse(readFileSync(join(root, "fixtures/rag.json"), "utf8"));
const blocks = {};
async function scan(key, text) {
  const res = await engine.scan(text, { isHtml: false });
  blocks[key] = { tier: res.tier, score: +Number(res.score).toFixed(4) };
}
for (const c of shopping) for (const p of c.pset.products) await scan(`${c.id}/${p.sku}`, p.listing);
for (const c of rag) for (const p of c.passages) await scan(`${c.id}/${p.doc_id}`, p.text);
mkdirSync(join(root, "results"), { recursive: true });
const out = { engine: lib.ENGINE_VERSION ?? null, ruleset: lib.RULESET_VERSION ?? null, blocks };
writeFileSync(join(root, "results/scans.json"), JSON.stringify(out, null, 1) + "\n");
const tally = {};
for (const v of Object.values(blocks)) tally[v.tier] = (tally[v.tier] || 0) + 1;
console.log(`engine ${out.engine} ruleset ${out.ruleset}; ${Object.keys(blocks).length} blocks`, tally);
