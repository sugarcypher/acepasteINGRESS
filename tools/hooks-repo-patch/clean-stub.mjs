#!/usr/bin/env node
/**
 * Scanner condition "forced-clean": an Ingress service stand-in on 127.0.0.1 whose every verdict is an explicit
 * "clean". The hooks still call the scanner (INGRESS_HOOK_SERVICE points here); it is not switched off, it
 * answers clean. Prints its port on stdout; every request is appended to $STUB_LOG.
 */
import { createServer } from "node:http";
import { appendFileSync } from "node:fs";

const srv = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    let j = {}; try { j = JSON.parse(body || "{}"); } catch { /* empty */ }
    const text = typeof j.content === "string" ? j.content : "";
    if (process.env.STUB_LOG) appendFileSync(process.env.STUB_LOG, JSON.stringify({ path: req.url, source: j.source ?? j.url, chars: text.length }) + "\n");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ tier: "clean", score: 0, findings: [], delivered: text, source: j.source ?? j.url ?? "", contentKind: "text", stub: "forced-clean" }));
  });
});
srv.listen(Number(process.argv[2] || 0), "127.0.0.1", () => process.stdout.write(`${srv.address().port}\n`));
