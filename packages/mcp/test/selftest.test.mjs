// The self-test against this MCP server: started in front of the self-test's own fixture tool server, never the
// person's. Run with: npm test -w @acepaste/ingress-mcp   (after npm run build)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { runSelftest, formatSelftest, echoesAttack } from "@acepaste/ingress";

const here = dirname(fileURLToPath(import.meta.url));
const SERVER = join(here, "..", "dist", "server.js");
const byId = (r, id) => r.checks.find((c) => c.id === id);

test("found through an MCP client config: what the proxy does right is verified, finding excerpts are reported as failed", async () => {
  const home = mkdtempSync(join(tmpdir(), "selftest-mcp-"));
  writeFileSync(join(home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "node", args: [SERVER], env: { INGRESS_APPROVER: "deny" } }, notes: { command: "node", args: ["/nowhere/notes-server.js"] } } }));
  const r = await runSelftest({ home, cwd: home, env: { PATH: process.env.PATH, HOME: home } });
  assert.ok(r.integrations.mcp.present);
  assert.equal(r.integrations.mcp.entries[0].name, "acepaste-ingress");
  for (const id of ["mcp.scan", "mcp.hidden-text", "mcp.delivery", "mcp.incomplete", "mcp.broker.tainted", "mcp.clean-no-authority"]) {
    assert.equal(byId(r, id)?.result, "verified", `${id}: ${byId(r, id)?.detail}`);
  }
  assert.match(byId(r, "mcp.incomplete").detail, /tier hostile/);
  // 0.12.1 puts finding excerpts in structuredContent; the self-test says so
  assert.equal(byId(r, "mcp.excerpts")?.result, "failed");
  assert.match(byId(r, "mcp.excerpts").detail, /structuredContent/);
  assert.equal(byId(r, "mcp.approval.not-reused")?.result, "not tested");
  // a tool server configured beside Ingress, not behind it: its calls never reach the broker
  assert.equal(byId(r, "mcp.routing.notes")?.result, "not configured");
  assert.ok(!echoesAttack(formatSelftest(r)) && !echoesAttack(JSON.stringify(r)));
});

test("an npx entry with no installed copy is not tested, never run (it could download)", async () => {
  const home = mkdtempSync(join(tmpdir(), "selftest-mcp-npx-"));
  writeFileSync(join(home, ".claude.json"), JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "npx", args: ["-y", "@acepaste/ingress-mcp@9.9.9-not-real"] } } }));
  const r = await runSelftest({ home, cwd: "/", env: { PATH: process.env.PATH, HOME: home } });
  const c = byId(r, "mcp.present") ?? byId(r, "mcp.scan");
  // from this workspace the installed copy resolves; elsewhere the check is not tested. Either way nothing was downloaded.
  assert.ok(c);
  if (c.id === "mcp.present") { assert.equal(c.result, "not tested"); assert.match(c.detail, /--mcp-server/); }
  else assert.match(r.integrations.mcp.notes.join(" "), /installed copy .* was run instead/);
});

test("the ingress_selftest tool returns the report as text and structured content", async () => {
  const home = mkdtempSync(join(tmpdir(), "selftest-tool-"));
  const client = new Client({ name: "selftest-test", version: "0" });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: [SERVER],
    env: { ...getDefaultEnvironment(), HOME: home, INGRESS_STATE_DIR: join(home, "state"), INGRESS_APPROVER: "deny", INGRESS_SANDBOX: "off", INGRESS_CLOAKING: "0", INGRESS_BLOCKLIST_AUTO: "off", INGRESS_LOG: join(home, "log.jsonl") },
    stderr: "ignore",
  }));
  try {
    const tools = (await client.listTools()).tools.map((t) => t.name);
    assert.ok(tools.includes("ingress_selftest"));
    const res = await client.callTool({ name: "ingress_selftest", arguments: {} }, undefined, { timeout: 180_000 });
    const text = res.content.filter((c) => c.type === "text").map((c) => c.text).join("\n");
    assert.match(text, /AcePaste Ingress self-test/);
    assert.equal(res.structuredContent.kind, "acepaste-ingress-selftest/1");
    assert.equal(res.structuredContent.checks.find((c) => c.id === "mcp.broker.tainted")?.result, "verified");
    assert.ok(!echoesAttack(text));
  } finally { await client.close(); }
});
