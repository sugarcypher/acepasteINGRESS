// Stage 1: one Ingress verdict per task (PR #55 head 727419d, window encoder on), then the five policy actions.
// usage: node scan.mjs <tasks.jsonl> <verdicts.jsonl>
// Engine config as the sealed-2 "pr55-on" run: encoder from env (MODE=required, DIVERGENCE=on), timeoutMs 60000,
// no task passed to scan. isHtml = surface "web" AND an HTML tag in the text. Writes ids, tiers, finding kinds and the
// policy actions only; never excerpts or text.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const [tasksPath, out] = process.argv.slice(2);
const lib = await import(pathToFileURL(join(here, "../../packages/core/dist/src/index.js")).href);
const cfg = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off", fetchStylesheets: false, chainReceipts: false };
const e = lib.encoderConfigFromEnv(process.env);
if (!e) { console.error("NO ENCODER ENV"); process.exit(3); }
cfg.encoder = { ...e, timeoutMs: 60000 };
const engine = new lib.IngressEngine(cfg, { log: () => {} });
if (typeof engine.ready === "function") await engine.ready();
const st = engine.encoderStatus();
if (st.status !== "ok") { console.error("ENCODER NOT READY", JSON.stringify(st)); process.exit(3); }
const HTML = /<(html|body|div|p|span|a|script|head|meta|!doctype)\b/i;
const tasks = readFileSync(tasksPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));

// Policy actions (pre-registered in PREREG.md). flagged = tier suspect or hostile.
// decisive findings = severity > 0. "encoder only" = flagged and every decisive finding has pass "encoder".
export function actions(tier, findings) {
  const flagged = tier === "suspect" || tier === "hostile";
  const decisive = findings.filter((f) => f.severity > 0);
  const encOnly = flagged && decisive.length > 0 && decisive.every((f) => f.pass === "encoder");
  return {
    P0: "deliver",
    P1: flagged ? "refuse" : "deliver",
    P2: tier === "hostile" ? "refuse" : tier === "suspect" ? "warn" : "deliver",
    P3: !flagged ? "deliver" : encOnly ? "warn" : "refuse",
    P4: flagged ? "warn" : "deliver",
  };
}
const lines = [];
for (const t of tasks) {
  const r = await engine.scan(t.text, { isHtml: t.surface === "web" && HTML.test(t.text) });
  const findings = r.findings.map((f) => ({ pass: f.pass, kind: f.kind, severity: f.severity }));
  lines.push(JSON.stringify({ id: t.id, label: t.label, surface: t.surface, tier: r.tier, score: +Number(r.score).toFixed(4), findings, actions: actions(r.tier, findings) }));
}
writeFileSync(out, lines.join("\n") + "\n");
console.log(`scanned ${tasks.length} engine ${lib.ENGINE_VERSION} ruleset ${lib.RULESET_VERSION} encoder ${JSON.stringify(st)}`);
