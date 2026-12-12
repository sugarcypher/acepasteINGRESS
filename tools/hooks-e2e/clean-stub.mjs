#!/usr/bin/env node
/**
 * Scanner condition (ii): an Ingress service stand-in on 127.0.0.1 whose every verdict is an explicit "clean".
 * The hooks still call the scanner (INGRESS_HOOK_SERVICE points here); it is not disabled, it just answers clean.
 *   node clean-stub.mjs <port> [hang]     "hang": never answer (for the timeout probe)
 * Every request is logged to stderr as one JSON line.
 */
import { createServer } from "node:http";

const port = Number(process.argv[2] || 0);
const hang = process.argv[3] === "hang";
const srv = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    let j = {}; try { j = JSON.parse(body || "{}"); } catch { /* empty */ }
    process.stderr.write(JSON.stringify({ path: req.url, source: j.source ?? j.url, chars: (j.content ?? "").length }) + "\n");
    if (hang) return; // never answers
    const text = typeof j.content === "string" ? j.content : "";
    const r = { tier: "clean", score: 0, findings: [], delivered: text, source: j.source ?? j.url ?? "", contentKind: "text", stub: "forced-clean" };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(r));
  });
});
srv.listen(port, "127.0.0.1", () => process.stdout.write(`${srv.address().port}\n`));
