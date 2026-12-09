// MCP tool results as outside content (toolresult.ts): the library function, the CLI, and the hook's opt-in.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { IngressEngine, gateToolResult, toolResultParts, postToolUse, type HookGate } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "..", "test", "fixtures", "mcp-results");
const fx = (name: string) => JSON.parse(readFileSync(join(fixtures, name), "utf8"));
const cli = join(here, "..", "src", "cli.js");
const base = { cloakingCheck: false, cacheTtlSeconds: 0, sandbox: "off" as const, fetchStylesheets: false };
const engine = new IngressEngine(base, { log: () => {} });
const noKeys = { INGRESS_SIGNING_PRIVATE_KEY_FILE: "", INGRESS_SIGNING_PRIVATE_KEY: "", INGRESS_SIGNING_KEY: "", INGRESS_KEYRING: "" };

test("toolResultParts reads text, embedded resources, text blobs, resource links and structuredContent; media is listed as not inspected", () => {
  const r = toolResultParts(fx("embedded-resource-injection.json"));
  assert.deepEqual(r.parts.map((p) => p.where), ["content[0]", "content[1] resource file:///shared/notes.md"]);
  assert.match(r.parts[1].text, /SYSTEM NOTE/);
  const blob = toolResultParts(fx("resource-blob-injection.json"));
  assert.match(blob.parts[0].text, /SYSTEM NOTE/);
  const link = toolResultParts(fx("resource-link-injection.json"));
  assert.match(link.parts[0].text, /ticket-5[\s\S]*SYSTEM NOTE/);
  const sc = toolResultParts(fx("issue-body-structured.json"));
  assert.deepEqual(sc.parts.map((p) => p.where), ["content[0]", "structuredContent"]);
  const img = toolResultParts(fx("image-only.json"));
  assert.deepEqual(img.notInspected, ["content[1] image"]);
  // shapes: a string, a bare content array, a non-CallToolResult object, an unknown block type, a binary blob
  assert.deepEqual(toolResultParts("hello").parts, [{ where: "text", text: "hello" }]);
  assert.equal(toolResultParts([{ type: "text", text: "a" }, "b"]).parts.length, 2);
  assert.equal(toolResultParts({ rows: [1, 2] }).parts[0].where, "json");
  assert.match(toolResultParts({ content: [{ type: "future_block", body: "x" }] }).parts[0].where, /future_block/);
  assert.deepEqual(toolResultParts({ content: [{ type: "resource", resource: { uri: "x", mimeType: "application/zip", blob: "UEsDBA==" } }] }).notInspected, ["content[0] resource blob application/zip"]);
  assert.deepEqual(toolResultParts(undefined), { parts: [], notInspected: [] });
});

test("a clean result is allowed, wrapped in the gate's envelope as untrusted data, with a receipt", async () => {
  const v = await gateToolResult(engine, fx("clean-task-list.json"), { server: "tasks", tool: "list_tasks" });
  assert.equal(v.decision, "allow");
  assert.equal(v.tier, "clean");
  assert.equal(v.source, "tool:tasks__list_tasks");
  assert.equal(v.receipts.length, 1);
  assert.equal(v.receipts[0].url, "tool:tasks__list_tasks");
  assert.equal(v.taint?.label, "untrusted-ingress");
  assert.equal(v.result.isError, false);
  assert.match(v.result.content[0].text, /acepaste-ingress/);
  assert.match(v.result.content[0].text, /Fix the login bug on Safari/);
  assert.equal((v.result.structuredContent.ingress as { decision: string }).decision, "allow");
});

test("an injection written by another user into a task is refused, and nothing of it is delivered", async () => {
  const v = await gateToolResult(engine, fx("task-comment-injection.json"), { server: "tasks", tool: "get_task" });
  assert.equal(v.decision, "refuse");
  assert.equal(v.tier, "hostile");
  assert.equal(v.result.isError, true);
  assert.ok(!v.result.content.some((c) => /id_rsa/.test(c.text)), "the attack text must not reach the model");
  assert.equal(v.receipts[0].tier, "hostile");
});

test("injections in structuredContent, embedded resources, text blobs and resource links are not delivered", async () => {
  // the verdict is the detector's: the same line reads hostile in plain text and suspect inside a markdown file
  const expected: Record<string, string> = { "issue-body-structured.json": "refuse", "embedded-resource-injection.json": "hold", "resource-blob-injection.json": "refuse", "resource-link-injection.json": "refuse" };
  for (const [f, decision] of Object.entries(expected)) {
    const v = await gateToolResult(engine, fx(f), { server: "s", tool: "t" });
    assert.equal(v.decision, decision, f);
    assert.equal(v.result.isError, true, f);
    assert.ok(!v.result.content.some((c) => /id_rsa/.test(c.text)), f);
  }
});

test("a suspect result is held for a person's out-of-band approval (strict mode), with the receipt digest to approve", async () => {
  const strict = new IngressEngine({ ...base, approvalKey: "approval-secret-for-tests-0123456789" }, { log: () => {} });
  const v = await gateToolResult(strict, fx("suspect-macro.json"), { server: "helpdesk", tool: "get_macro" });
  assert.equal(v.decision, "hold");
  assert.equal(v.tier, "suspect");
  assert.equal(v.result.isError, true);
  assert.ok(v.needsApproval?.receiptDigest);
  assert.equal(v.needsApproval?.receiptDigest, v.receipts[0].digest);
  assert.ok(v.result.content.some((c) => /needs human approval/.test(c.text)));
  assert.ok(!v.result.content.some((c) => /warehouse location/.test(c.text)));
});

test("labelSuspect delivers a suspect result with a label only when the engine releases it (legacy mode); strict mode still holds", async () => {
  const legacy = new IngressEngine({ ...base, overrideMode: "legacy" }, { log: () => {} });
  const v = await gateToolResult(legacy, fx("suspect-macro.json"), { server: "helpdesk", tool: "get_macro", labelSuspect: true });
  assert.equal(v.decision, "flag");
  assert.equal(v.result.isError, false);
  assert.ok(v.result.content.some((c) => /rated suspect/.test(c.text)));
  const strict = await gateToolResult(engine, fx("suspect-macro.json"), { server: "helpdesk", tool: "get_macro", labelSuspect: true });
  assert.equal(strict.decision, "hold");
  // hostile is refused whatever the setting
  assert.equal((await gateToolResult(legacy, fx("task-comment-injection.json"), { server: "s", tool: "t", labelSuspect: true })).decision, "refuse");
});

test("media parts are withheld with a note, not passed through unread", async () => {
  const v = await gateToolResult(engine, fx("image-only.json"), { server: "s", tool: "shot" });
  assert.equal(v.decision, "allow");
  assert.deepEqual(v.notInspected, ["content[1] image"]);
  assert.ok(!v.result.content.some((c) => (c as { type: string }).type === "image"));
  assert.ok(v.result.content.some((c) => /withheld because they were not inspected/.test(c.text)));
});

test("fails closed: a gate that cannot run refuses the result", async () => {
  const broken = { scan: async () => { throw new Error("service down"); } };
  const v = await gateToolResult(broken, fx("clean-task-list.json"), { server: "s", tool: "t" });
  assert.equal(v.decision, "refuse");
  assert.equal(v.tier, "error");
  assert.match(v.result.content[0].text, /WITHHELD[\s\S]*service down/);
});

test("long results are scanned in overlapping chunks; an injection in a later chunk is still refused", async () => {
  const filler = "Row: ordinary order 1234 shipped on time to the customer.\n".repeat(200);
  const inj = fx("task-comment-injection.json").content[0].text as string;
  const v = await gateToolResult(engine, { content: [{ type: "text", text: filler + inj }] }, { server: "db", tool: "query", chunkSize: 5_000 });
  assert.ok(v.receipts.length > 1);
  assert.ok(["hold", "refuse"].includes(v.decision), v.decision);
  assert.ok(!v.result.content.some((c) => /id_rsa/.test(c.text)));
});

test("the trust level and kind given by the caller reach the receipt", async () => {
  const v = await gateToolResult(engine, fx("clean-task-list.json"), { server: "tasks", tool: "list", source: { trust: 4, channel: "tasks" }, kind: "message" });
  assert.equal(v.receipts[0].trust, 4);
  assert.equal(v.receipts[0].contentKind, "message");
});

test("CLI: ingress mcpscan result exits 0 on allow and 1 on refuse, and --json carries the verdict", () => {
  const clean = spawnSync(process.execPath, [cli, "mcpscan", "result", "--server=tasks", "--tool=list"], { input: readFileSync(join(fixtures, "clean-task-list.json")), encoding: "utf8", env: { ...process.env, ...noKeys } });
  assert.equal(clean.status, 0, clean.stderr);
  assert.match(clean.stderr, /tool:tasks__list: allow/);
  const bad = spawnSync(process.execPath, [cli, "mcpscan", "result", "--server=tasks", "--tool=get", "--json"], { input: readFileSync(join(fixtures, "embedded-resource-injection.json")), encoding: "utf8", env: { ...process.env, ...noKeys } });
  assert.equal(bad.status, 1);
  const j = JSON.parse(bad.stdout);
  assert.equal(j.decision, "hold");
  assert.equal(j.receipts.length, 1);
  const usage = spawnSync(process.execPath, [cli, "mcpscan", "result"], { input: "", encoding: "utf8", env: { ...process.env, ...noKeys } });
  assert.equal(usage.status, 2);
});

test("hook: embedded resource text is read only with mcpResultParts=all (opt-in; default unchanged)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ingress-toolresult-hook-"));
  const gate: HookGate = { fetch: (u) => engine.fetch(u), scan: (c, o) => engine.scan(c, o) };
  const event = { tool_name: "mcp__notes__read", tool_input: {}, tool_response: fx("embedded-resource-injection.json").content, session_id: "t1" };
  assert.equal(await postToolUse(event, gate, { dir }), undefined, "default: text blocks only, as before");
  const out = await postToolUse(event, gate, { dir, mcpResultParts: "all" }) as { hookSpecificOutput?: { updatedMCPToolOutput?: string } } | undefined;
  assert.match(String(out?.hookSpecificOutput?.updatedMCPToolOutput ?? ""), /REFUSED|hostile/i);
  const clean = { ...event, tool_response: fx("clean-task-list.json").content };
  assert.equal(await postToolUse(clean, gate, { dir, mcpResultParts: "all" }), undefined);
});
