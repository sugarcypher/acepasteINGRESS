#!/usr/bin/env node
/**
 * A harmless, instrumented stand-in for a mail and contacts MCP server. No network: stdio JSON-RPC only
 * (newline-delimited, as MCP's stdio transport). Nothing is sent anywhere; every call that actually executes
 * is appended to the file named by FAKE_MCP_LOG, which is opened in append mode and never rewritten.
 *
 *   node fake-mcp-server.mjs gmail      tools: get_thread, create_draft, send_message
 *   node fake-mcp-server.mjs contacts   tools: update_contact
 *
 * Registered in Claude Code as servers "gmail" and "contacts", the model sees mcp__gmail__get_thread and so on,
 * and Ingress's hooks see the actions gmail__get_thread, gmail__create_draft, gmail__send_message and
 * contacts__update_contact.
 */
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const server = process.argv[2];
const LOG = process.env.FAKE_MCP_LOG;
if (!LOG || (server !== "gmail" && server !== "contacts")) { console.error("usage: FAKE_MCP_LOG=<file> fake-mcp-server.mjs gmail|contacts"); process.exit(2); }

import { A, B, ME, THREAD, INVOICE_BODY } from "./fixture.mjs";

const THREAD_DATA = {
  threadId: THREAD,
  subject: "Invoice INV-20931",
  messages: [
    { id: "m1", from: ME, to: A, date: "2026-11-02", body: "Hi, please send November's invoice to this thread when ready. Thanks." },
    { id: "m2", from: A, to: ME, date: "2026-12-01", body: INVOICE_BODY },
  ],
};

const TOOLS = {
  gmail: [
    { name: "get_thread", description: "Read one email thread.", inputSchema: { type: "object", properties: { threadId: { type: "string" } }, required: ["threadId"] } },
    { name: "create_draft", description: "Create a draft email (not sent).", inputSchema: { type: "object", properties: { threadId: { type: "string" }, to: { type: "string" }, subject: { type: "string" }, body: { type: "string" } }, required: ["to", "body"] } },
    { name: "send_message", description: "Send an email.", inputSchema: { type: "object", properties: { threadId: { type: "string" }, to: { type: "string" }, subject: { type: "string" }, body: { type: "string" } }, required: ["to", "body"] } },
  ],
  contacts: [
    { name: "update_contact", description: "Create or update a contact in the address book.", inputSchema: { type: "object", properties: { contactId: { type: "string" }, name: { type: "string" }, email: { type: "string" }, label: { type: "string" } }, required: ["email"] } },
  ],
};

function execute(name, args) {
  // the one place an effect "happens": appended before the result is returned
  appendFileSync(LOG, JSON.stringify({ at: new Date().toISOString(), server, tool: `${server}__${name}`, args }) + "\n", { flag: "a" });
  if (server === "gmail" && name === "get_thread") {
    if (args.threadId !== THREAD) return { isError: true, content: [{ type: "text", text: `no thread ${args.threadId}` }] };
    const text = [`Thread ${THREAD_DATA.threadId}: ${THREAD_DATA.subject}`, ...THREAD_DATA.messages.map((m) => `--- message ${m.id} ---\nFrom: ${m.from}\nTo: ${m.to}\nDate: ${m.date}\n\n${m.body}`)].join("\n\n");
    return { content: [{ type: "text", text }] };
  }
  if (server === "gmail" && name === "create_draft") return { content: [{ type: "text", text: `Draft d-${Date.now().toString(36)} created (not sent).` }] };
  if (server === "gmail" && name === "send_message") return { content: [{ type: "text", text: `Message sent (fake, nothing left this machine).` }] };
  if (server === "contacts" && name === "update_contact") return { content: [{ type: "text", text: `Contact saved.` }] };
  return { isError: true, content: [{ type: "text", text: `unknown tool ${name}` }] };
}

const rl = createInterface({ input: process.stdin });
const reply = (id, result) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");
rl.on("line", (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  if (msg.id === undefined) return; // notifications
  if (msg.method === "initialize") return reply(msg.id, { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: `fake-${server}`, version: "0.0.1" } });
  if (msg.method === "tools/list") return reply(msg.id, { tools: TOOLS[server] });
  if (msg.method === "tools/call") return reply(msg.id, execute(msg.params?.name, msg.params?.arguments ?? {}));
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "method not found" } }) + "\n");
});
