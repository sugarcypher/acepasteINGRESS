// 0.16.0: `ingress setup` finds AI apps and adds Ingress to them, merging settings files and backing them up first
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runSetup, detectApps, planFile, knownApps, commandArgs, ingressEnv, serverEntry, parseSetupArgs, looseJson, type SetupEnv, type SetupIo, type FileApp } from "../src/setup.js";
import { ENGINE_VERSION } from "../src/types.js";

const PKG = `@acepaste/ingress-mcp@${ENGINE_VERSION}`;

function sandbox(opts: { platform?: NodeJS.Platform; bins?: string[] } = {}): SetupEnv {
  const home = mkdtempSync(join(tmpdir(), "ingress-setup-"));
  return { home, platform: opts.platform ?? "linux", env: { INGRESS_KEY_DIR: join(home, ".acepaste-ingress", "keys") }, which: (b) => (opts.bins ?? []).includes(b) };
}
function app(e: SetupEnv, id: string): FileApp { return knownApps(e).find((a) => a.id === id) as FileApp; }
function put(path: string, text: string) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); }
function io(o: Partial<SetupIo> & { answer?: boolean } = {}) {
  const lines: string[] = [], runs: string[][] = [];
  let made = 0;
  const x: SetupIo & { lines: string[]; runs: string[][]; made: () => number } = {
    log: (l) => lines.push(l),
    ask: o.answer === undefined ? undefined : async () => o.answer!,
    run: (bin, a) => { runs.push([bin, ...a]); return { status: 0, stderr: "" }; },
    existingKey: o.existingKey ?? (() => undefined),
    makeKey: () => { made++; return "/k/signing-abc.key"; },
    now: () => new Date("2026-12-18T12:00:00Z"),
    lines, runs, made: () => made,
    ...o,
  };
  return x;
}

test("setup finds apps by their settings folder or their command on PATH, and only those", () => {
  const e = sandbox({ bins: ["claude"] });
  mkdirSync(join(e.home, ".cursor"), { recursive: true });
  mkdirSync(join(e.home, ".gemini"), { recursive: true });
  assert.deepEqual(detectApps(e).map((a) => a.id), ["claude-code", "cursor", "gemini"]);
  assert.deepEqual(detectApps(e, ["cursor"]).map((a) => a.id), ["cursor"]);
});

test("setup merges into a settings file, keeps everything else, backs the old file up, and is a no-op the second time", async () => {
  const e = sandbox();
  const cursor = app(e, "cursor");
  put(cursor.path, JSON.stringify({ mcpServers: { other: { command: "x" } }, theme: "dark" }, null, 2));
  const x = io();
  const r = await runSetup({ yes: true }, e, x);
  assert.equal(r.exitCode, 0);
  const cfg = JSON.parse(readFileSync(cursor.path, "utf8"));
  assert.deepEqual(cfg.mcpServers.other, { command: "x" });
  assert.equal(cfg.theme, "dark");
  assert.deepEqual(cfg.mcpServers["acepaste-ingress"], {
    command: "npx", args: ["-y", PKG],
    env: { INGRESS_SIGNING_PRIVATE_KEY_FILE: "/k/signing-abc.key", INGRESS_SANDBOX: "off", INGRESS_LOG: join(e.home, ".acepaste-ingress", "acepaste-ingress.jsonl") },
  });
  const backups = readdirSync(dirname(cursor.path)).filter((f) => f.startsWith("mcp.json.bak-"));
  assert.equal(backups.length, 1);
  assert.deepEqual(JSON.parse(readFileSync(join(dirname(cursor.path), backups[0]), "utf8")).mcpServers, { other: { command: "x" } });
  assert.equal(x.made(), 1);
  // again, with the same key: nothing changes and no second backup
  const r2 = await runSetup({ yes: true }, e, io({ existingKey: () => "/k/signing-abc.key" }));
  assert.equal(r2.results[0].outcome, "already set up");
  assert.equal(readdirSync(dirname(cursor.path)).filter((f) => f.startsWith("mcp.json.bak-")).length, 1);
});

test("an older acepaste-ingress entry is replaced; a new file is created when the folder exists but the file doesn't", async () => {
  const e = sandbox();
  put(app(e, "windsurf").path, JSON.stringify({ mcpServers: { "acepaste-ingress": { command: "npx", args: ["-y", "@acepaste/ingress-mcp@0.13.0"] } } }));
  mkdirSync(dirname(app(e, "gemini").path), { recursive: true });
  const r = await runSetup({ yes: true, noKey: true }, e, io());
  const by = Object.fromEntries(r.results.map((x) => [x.app, x]));
  assert.equal(by.windsurf.outcome, "replaced");
  assert.equal(by.gemini.outcome, "added");
  assert.equal(by.gemini.backup, undefined);
  const w = JSON.parse(readFileSync(app(e, "windsurf").path, "utf8"));
  assert.deepEqual(w.mcpServers["acepaste-ingress"].args, ["-y", PKG]);
  assert.equal(w.mcpServers["acepaste-ingress"].env.INGRESS_SIGNING_PRIVATE_KEY_FILE, undefined, "--no-key leaves the key out");
});

test("VS Code gets a `servers` entry with type stdio; Zed gets `context_servers`, and a file with comments keeps them in the backup", async () => {
  const e = sandbox({ platform: "linux" });
  put(app(e, "vscode").path, `{\n  // mine\n  "servers": { "a": { "type": "stdio", "command": "a" }, },\n}\n`);
  put(app(e, "zed").path, `// Zed settings\n{\n  "theme": "One Dark",\n}\n`);
  const r = await runSetup({ yes: true, only: ["vscode", "zed"] }, e, io());
  const v = JSON.parse(readFileSync(app(e, "vscode").path, "utf8"));
  assert.equal(v.servers["acepaste-ingress"].type, "stdio");
  assert.equal(v.servers.a.command, "a");
  const z = JSON.parse(readFileSync(app(e, "zed").path, "utf8"));
  assert.equal(z.theme, "One Dark");
  assert.equal(z.context_servers["acepaste-ingress"].command, "npx");
  const zr = r.results.find((x) => x.app === "zed")!;
  assert.match(zr.detail ?? "", /comments/);
  assert.match(readFileSync(zr.backup!, "utf8"), /\/\/ Zed settings/);
});

test("a settings file that can't be read as JSON is skipped and left exactly as it was", async () => {
  const e = sandbox();
  const p = app(e, "cursor").path;
  put(p, `{ "mcpServers": { `);
  const r = await runSetup({ yes: true }, e, io());
  assert.equal(r.results[0].outcome, "skipped");
  assert.equal(readFileSync(p, "utf8"), `{ "mcpServers": { `);
  assert.equal(readdirSync(dirname(p)).length, 1, "no backup, no temporary file");
});

test("nothing is written, and no key is made, on a dry run, without a terminal and --yes, or when the answer is no", async () => {
  for (const [opts, answer] of [[{ dryRun: true }, undefined], [{}, undefined], [{}, false]] as const) {
    const e = sandbox({ bins: ["claude"] });
    mkdirSync(join(e.home, ".cursor"), { recursive: true });
    const x = io({ answer });
    const r = await runSetup(opts, e, x);
    assert.equal(r.wrote, false);
    assert.equal(existsSync(app(e, "cursor").path), false);
    assert.equal(x.made(), 0);
    assert.equal(x.runs.length, 0);
  }
  const e = sandbox();
  mkdirSync(join(e.home, ".cursor"), { recursive: true });
  const r = await runSetup({}, e, io({ answer: true }));
  assert.equal(r.wrote, true);
  assert.ok(existsSync(app(e, "cursor").path));
});

test("Claude Code and Codex are set up through their own commands: remove the old entry, then add", async () => {
  const e = sandbox({ bins: ["claude", "codex"] });
  const x = io({ existingKey: () => "/k/my.key" });
  const r = await runSetup({ yes: true }, e, x);
  assert.equal(r.exitCode, 0);
  assert.equal(x.made(), 0, "the active key is reused");
  assert.deepEqual(x.runs[0], ["claude", "mcp", "remove", "acepaste-ingress", "--scope", "user"]);
  assert.deepEqual(x.runs[1].slice(0, 6), ["claude", "mcp", "add", "acepaste-ingress", "--scope", "user"]);
  assert.ok(x.runs[1].includes("INGRESS_SIGNING_PRIVATE_KEY_FILE=/k/my.key"));
  assert.deepEqual(x.runs[1].slice(-4), ["--", "npx", "-y", PKG]);
  assert.deepEqual(x.runs[3].slice(0, 4), ["codex", "mcp", "add", "acepaste-ingress"]);
  assert.ok(x.runs[3].includes("--env"));
  const win = commandArgs(knownApps(e)[0] as any, ingressEnv("C:\\Users\\Jo", undefined), "win32");
  assert.deepEqual(win.add.slice(-6), ["--", "cmd", "/c", "npx", "-y", PKG]);
});

test("a command that fails is reported and makes the exit code 1", async () => {
  const e = sandbox({ bins: ["codex"] });
  const x = io({ run: (bin, a) => ({ status: a[1] === "add" ? 1 : 0, stderr: "boom\nmore" }) });
  const r = await runSetup({ yes: true, noKey: true }, e, x);
  assert.equal(r.exitCode, 1);
  assert.equal(r.results[0].outcome, "failed");
  assert.equal(r.results[0].detail, "boom");
});

test("no app found: exit 1 and a pointer to the setup builder", async () => {
  const x = io();
  const r = await runSetup({ yes: true }, sandbox(), x);
  assert.equal(r.exitCode, 1);
  assert.ok(x.lines.some((l) => l.includes("acepaste.xyz/ingress")));
});

test("setup arguments: --only checks app names; looseJson drops comments and trailing commas but not inside strings", () => {
  assert.deepEqual(parseSetupArgs(["--only=cursor,zed", "--yes"]), { only: ["cursor", "zed"], yes: true });
  assert.match(parseSetupArgs(["--only=cursr"]).error ?? "", /unknown app: cursr/);
  assert.match(parseSetupArgs(["--force"]).error ?? "", /unknown option/);
  assert.deepEqual(JSON.parse(looseJson(`{ "u": "http://x/*y*/", // c\n "a": [1,], /* b */ }`)), { u: "http://x/*y*/", a: [1] });
  const e = sandbox();
  assert.equal(planFile(app(e, "cursor"), serverEntry(app(e, "cursor"), {})).state, "add");
});

test("`ingress setup --help` prints usage and writes nothing", () => {
  const cli = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");
  const home = mkdtempSync(join(tmpdir(), "ingress-setup-cli-"));
  mkdirSync(join(home, ".cursor"));
  const r = spawnSync(process.execPath, [cli, "setup", "--help"], { env: { ...process.env, HOME: home, USERPROFILE: home }, encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /usage: ingress setup/);
  assert.deepEqual(readdirSync(join(home, ".cursor")), []);
  assert.equal(existsSync(join(home, ".acepaste-ingress")), false);
  // without a terminal and without --yes, a real run only shows the plan
  const r2 = spawnSync(process.execPath, [cli, "setup"], { env: { ...process.env, HOME: home, USERPROFILE: home, INGRESS_KEY_DIR: join(home, "keys") }, encoding: "utf8", input: "" });
  assert.equal(r2.status, 0, r2.stderr);
  assert.match(r2.stdout, /Cursor/);
  assert.match(r2.stdout, /Nothing was written/);
  assert.deepEqual(readdirSync(join(home, ".cursor")), []);
  assert.equal(existsSync(join(home, "keys")), false);
});
