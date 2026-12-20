/**
 * `ingress setup`: one command that makes a signing key (or reuses the active one), finds the AI apps on this machine
 * that can run MCP servers, and adds Ingress to each of them.
 *
 * Settings files are merged, never replaced: every other key and server is kept, the file as it was is copied to
 * <file>.bak-<time> first, and the new file is written beside the real file (a symlink is followed), flushed to disk and
 * renamed into place. Claude Code and Codex are set up through their own `mcp add` commands, with their settings file
 * backed up first and the old entry put back if the new one can't be added. Nothing is written before the person says yes (or passes --yes); without a
 * terminal to ask in, setup only shows the plan.
 */
import { closeSync, copyFileSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readlinkSync, realpathSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { defaultKeyDir, generateKeyFiles, readKeyring } from "./keys.js";
import { ENGINE_VERSION } from "./types.js";

export const SETUP_USAGE = `usage: ingress setup [--yes] [--dry-run] [--only=app,app] [--no-key] [--json]
  makes a signing key (or reuses your active one), finds the AI apps on this machine that can run MCP servers, and
  adds Ingress to each: Claude Code, Codex, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed, Cline.
  Settings files are merged (everything else in them is kept) and backed up to <file>.bak-<time> first.
  --yes        write without asking      --dry-run   show the plan, write nothing
  --only=...   only these apps (claude-code, codex, claude-desktop, cursor, vscode, windsurf, gemini, zed, cline)
  --no-key     leave receipts unsigned (chained only)`;

export type SetupAppId = "claude-code" | "codex" | "claude-desktop" | "cursor" | "vscode" | "windsurf" | "gemini" | "zed" | "cline";
export const SETUP_APP_IDS: SetupAppId[] = ["claude-code", "codex", "claude-desktop", "cursor", "vscode", "windsurf", "gemini", "zed", "cline"];

interface AppBase { id: SetupAppId; name: string; restart: string }
export interface FileApp extends AppBase { kind: "file"; path: string; key: "mcpServers" | "servers" | "context_servers"; stdioType?: boolean }
export interface CommandApp extends AppBase { kind: "command"; bin: "claude" | "codex" }
export type SetupApp = FileApp | CommandApp;

export interface SetupEnv {
  home: string;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  /** is this program on PATH? */
  which: (bin: string) => boolean;
  /**
   * The full path of npx (Mac and Linux). Apps started from the Dock or a desktop launcher don't get the shell's PATH,
   * so a bare "npx" fails there for Node installed by Homebrew, nvm and the like; entries name npx by its full path and
   * carry a PATH that holds node.
   */
  npx?: string;
  /** does this path exist? (tests stand in for the real file system here) */
  exists?: (p: string) => boolean;
}

export function defaultSetupEnv(): SetupEnv {
  const platform = process.platform;
  return {
    home: homedir(),
    platform,
    env: process.env,
    which: (bin) => spawnSync(platform === "win32" ? "where" : "which", [bin], { stdio: "ignore" }).status === 0,
    npx: platform === "win32" ? undefined : resolveNpx(),
  };
}

function resolveNpx(): string | undefined {
  const r = spawnSync("/bin/sh", ["-c", "command -v npx"], { encoding: "utf8" });
  const p = (r.stdout || "").trim().split("\n")[0];
  return r.status === 0 && p.startsWith("/") ? p : undefined;
}

/** where each app keeps its MCP settings on this platform */
function appdata(e: SetupEnv): string { return e.env.APPDATA || join(e.home, "AppData", "Roaming"); }
function vscodeUser(e: SetupEnv): string {
  if (e.platform === "darwin") return join(e.home, "Library", "Application Support", "Code", "User");
  if (e.platform === "win32") return join(appdata(e), "Code", "User");
  return join(e.home, ".config", "Code", "User");
}

export function knownApps(e: SetupEnv): SetupApp[] {
  const claudeDesktopDir = e.platform === "darwin" ? join(e.home, "Library", "Application Support", "Claude")
    : e.platform === "win32" ? join(appdata(e), "Claude") : join(e.home, ".config", "Claude");
  const zedDir = e.platform === "win32" ? join(appdata(e), "Zed") : join(e.home, ".config", "zed");
  return [
    { id: "claude-code", name: "Claude Code", kind: "command", bin: "claude", restart: "start a new Claude Code session" },
    { id: "codex", name: "Codex", kind: "command", bin: "codex", restart: "start a new Codex session" },
    { id: "claude-desktop", name: "Claude Desktop", kind: "file", path: join(claudeDesktopDir, "claude_desktop_config.json"), key: "mcpServers", restart: "quit Claude Desktop fully and reopen it" },
    { id: "cursor", name: "Cursor", kind: "file", path: join(e.home, ".cursor", "mcp.json"), key: "mcpServers", restart: "quit Cursor fully and reopen it" },
    { id: "vscode", name: "VS Code", kind: "file", path: join(vscodeUser(e), "mcp.json"), key: "servers", stdioType: true, restart: "reload the VS Code window" },
    { id: "windsurf", name: "Windsurf", kind: "file", path: join(e.home, ".codeium", "windsurf", "mcp_config.json"), key: "mcpServers", restart: "restart Windsurf" },
    { id: "gemini", name: "Gemini CLI", kind: "file", path: join(e.home, ".gemini", "settings.json"), key: "mcpServers", restart: "start a new Gemini CLI session" },
    { id: "zed", name: "Zed", kind: "file", path: join(zedDir, "settings.json"), key: "context_servers", restart: "restart Zed" },
    { id: "cline", name: "Cline", kind: "file", path: join(vscodeUser(e), "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), key: "mcpServers", restart: "reload the VS Code window" },
  ];
}

/** an app counts as installed when its command is on PATH, or the folder its settings file lives in exists */
export function detectApps(e: SetupEnv, only?: SetupAppId[]): SetupApp[] {
  return knownApps(e).filter((a) => (!only || only.includes(a.id)) && (a.kind === "command" ? e.which(a.bin) : existsSync(dirname(a.path))));
}

export function ingressEnv(home: string, keyPath: string | undefined): Record<string, string> {
  const env: Record<string, string> = {};
  if (keyPath) env.INGRESS_SIGNING_PRIVATE_KEY_FILE = keyPath;
  env.INGRESS_SANDBOX = "off";
  env.INGRESS_LOG = join(home, ".acepaste-ingress", "acepaste-ingress.jsonl");
  return env;
}

export function mcpPackage(version = ENGINE_VERSION): string { return `@acepaste/ingress-mcp@${version}`; }

/** how to start the MCP server: npx by its full path (with a PATH that holds node) where it is known, else plain npx */
export function launch(e: Pick<SetupEnv, "platform" | "npx">, env: Record<string, string>, version = ENGINE_VERSION): { command: string; args: string[]; env: Record<string, string> } {
  const args = ["-y", mcpPackage(version)];
  if (e.npx && e.platform !== "win32") return { command: e.npx, args, env: { PATH: `${dirname(e.npx)}:/usr/bin:/bin`, ...env } };
  return { command: "npx", args, env };
}

export function serverEntry(app: FileApp, env: Record<string, string>, e: Pick<SetupEnv, "platform" | "npx"> = { platform: "linux" }, version = ENGINE_VERSION): Record<string, unknown> {
  const base = launch(e, env, version);
  return app.stdioType ? { type: "stdio", ...base } : base;
}

const PKG_ARG = /^@acepaste\/ingress-mcp(@[^\s]*)?$/;

/** an entry's command is an npx named by a full path that no longer exists (Node was upgraded or moved since setup) */
export function staleNpx(had: unknown, exists: (p: string) => boolean = existsSync): boolean {
  const c = had && typeof had === "object" ? (had as Record<string, unknown>).command : undefined;
  return typeof c === "string" && isAbsolute(c) && /(^|[\\/])npx(\.cmd)?$/i.test(c) && !exists(c);
}

/**
 * An acepaste-ingress entry that is already there is upgraded, not reconfigured: its command, key, log and every other
 * setting stay; the package pin moves to this release and settings it lacks are added. An entry that doesn't run the npm
 * package (a local build, another wrapper) is someone's deliberate choice: "custom", left as it is. One exception to
 * keeping the command: an npx path that no longer exists is pointed at this machine's npx, with the PATH that goes with it.
 */
export function upgradeEntry(had: unknown, fresh: { args: string[]; env: Record<string, string>; [k: string]: unknown }, exists: (p: string) => boolean = existsSync): Record<string, unknown> | "custom" {
  if (!had || typeof had !== "object" || Array.isArray(had)) return "custom";
  const h = had as Record<string, any>;
  if (!Array.isArray(h.args) || !h.args.some((a: unknown) => typeof a === "string" && PKG_ARG.test(a))) return "custom";
  const pin = fresh.args[fresh.args.length - 1];
  const args = h.args.map((a: unknown) => (typeof a === "string" && PKG_ARG.test(a) ? pin : a));
  const env: Record<string, unknown> = { ...fresh.env, ...(h.env && typeof h.env === "object" && !Array.isArray(h.env) ? h.env : {}) };
  const out: Record<string, unknown> = { ...fresh, ...h, args, env };
  if (staleNpx(h, exists) && typeof fresh.command === "string" && fresh.command !== h.command) {
    out.command = fresh.command;
    if (fresh.env.PATH) env.PATH = fresh.env.PATH;
    else delete env.PATH;
  }
  return out;
}

/** Drop // and /* *\/ comments and trailing commas outside strings (VS Code, Zed and Gemini settings allow them). */
export function looseJson(s: string): string {
  // one pass over the text, outside strings: `drop` says what to drop (comments first, then trailing commas)
  const pass = (t: string, drop: (t: string, i: number) => number): string => {
    let o = "", i = 0, inStr = false;
    while (i < t.length) {
      const c = t[i];
      if (inStr) {
        o += c;
        if (c === "\\" && i + 1 < t.length) { o += t[i + 1]; i += 2; continue; }
        if (c === '"') inStr = false;
        i++; continue;
      }
      if (c === '"') { inStr = true; o += c; i++; continue; }
      const skip = drop(t, i);
      if (skip > i) { i = skip; continue; }
      o += c; i++;
    }
    return o;
  };
  const noComments = pass(s, (t, i) => {
    if (t[i] === "/" && t[i + 1] === "/") { const e = t.indexOf("\n", i); return e < 0 ? t.length : e; }
    if (t[i] === "/" && t[i + 1] === "*") { const e = t.indexOf("*/", i + 2); return e < 0 ? t.length : e + 2; }
    return i;
  });
  return pass(noComments, (t, i) => {
    if (t[i] !== ",") return i;
    let j = i + 1;
    while (j < t.length && /\s/.test(t[j])) j++;
    return t[j] === "}" || t[j] === "]" ? i + 1 : i;
  });
}

export type FileState = "add" | "upgrade" | "unchanged" | "custom" | "unreadable";
export interface FilePlan { app: FileApp; state: FileState; next?: string; commentsDropped?: boolean; reason?: string; repaired?: boolean }

/** What adding Ingress to this settings file would do, and the file's new text. Reads only. */
export function planFile(app: FileApp, entry: Record<string, unknown>, exists: (p: string) => boolean = existsSync): FilePlan {
  let text = "";
  try { text = existsSync(app.path) ? readFileSync(app.path, "utf8") : ""; } catch (e) { return { app, state: "unreadable", reason: `can't read it (${(e as Error).message})` }; }
  let cfg: any = {}, commentsDropped = false;
  if (text.trim()) {
    try { cfg = JSON.parse(text); } catch {
      try { cfg = JSON.parse(looseJson(text)); commentsDropped = true; } catch (e) { return { app, state: "unreadable", reason: `it isn't valid JSON (${(e as Error).message}); add Ingress by hand` }; }
    }
  }
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return { app, state: "unreadable", reason: "it isn't one { … } block; add Ingress by hand" };
  const block = cfg[app.key];
  if (block !== undefined && (!block || typeof block !== "object" || Array.isArray(block))) return { app, state: "unreadable", reason: `its "${app.key}" isn't a { … } block; add Ingress by hand` };
  const had = block && Object.prototype.hasOwnProperty.call(block, "acepaste-ingress") ? block["acepaste-ingress"] : undefined;
  let next: Record<string, unknown> = entry;
  if (had !== undefined) {
    const u = upgradeEntry(had, entry as any, exists);
    if (u === "custom") return { app, state: "custom" };
    if (JSON.stringify(u) === JSON.stringify(had)) return { app, state: "unchanged" };
    next = u;
  }
  cfg[app.key] = { ...(block ?? {}), "acepaste-ingress": next };
  const repaired = had !== undefined && (had as Record<string, unknown>).command !== next.command;
  return { app, state: had === undefined ? "add" : "upgrade", next: JSON.stringify(cfg, null, 2) + "\n", commentsDropped, repaired };
}

function stamp(d: Date): string { return d.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15); }

/** the file a settings path really names: a symlink is followed (dotfile setups), so the write lands in its target */
export function writeTarget(path: string): string {
  let st;
  try { st = lstatSync(path); } catch { return path; }
  if (!st.isSymbolicLink()) return path;
  try { return realpathSync(path); } catch { return resolve(dirname(path), readlinkSync(path)); }
}

/** write `text` to a temp file beside `target`, flush it to disk, rename it into place; nothing half-written is left */
export function writeDurably(target: string, text: string, mode = 0o644): void {
  const dir = dirname(target);
  const tmp = join(dir, `.${target.slice(dir.length + 1)}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
  const buf = Buffer.from(text, "utf8");
  let fd: number | undefined, made = false;
  try {
    fd = openSync(tmp, "wx", mode);
    made = true;
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
    fsyncSync(fd);
    closeSync(fd); fd = undefined;
    renameSync(tmp, target);
    made = false;
  } finally {
    if (fd !== undefined) { try { closeSync(fd); } catch { /* already failing */ } }
    if (made) { try { unlinkSync(tmp); } catch { /* best effort */ } }
  }
  if (process.platform !== "win32") {
    let dfd: number | undefined;
    try { dfd = openSync(dir, "r"); fsyncSync(dfd); } catch { /* not supported here */ }
    finally { if (dfd !== undefined) { try { closeSync(dfd); } catch { /* ignore */ } } }
  }
}

/** copy a file to <file>.bak-<time> (a number added if that name is taken); returns the copy's path */
export function backupFile(path: string, now = new Date()): string {
  let backup = `${path}.bak-${stamp(now)}`;
  let n = 1;
  while (existsSync(backup)) backup = `${path}.bak-${stamp(now)}-${n++}`;
  copyFileSync(path, backup);
  return backup;
}

/**
 * Write a planned file: back up the old one, write the new one beside the real file (through a symlink if the path is
 * one), flush it and rename it into place. Returns the backup path.
 */
export function applyFile(p: FilePlan, now = new Date()): string | undefined {
  if (!p.next) return undefined;
  const target = writeTarget(p.app.path);
  mkdirSync(dirname(target), { recursive: true });
  let backup: string | undefined, mode: number | undefined;
  if (existsSync(target)) {
    backup = backupFile(p.app.path, now);
    try { mode = statSync(target).mode & 0o777; } catch { /* keep the default */ }
  }
  writeDurably(target, p.next, mode);
  return backup;
}

export interface LaunchEntry { command: string; args: string[]; env: Record<string, string> }

/** a new entry for Claude Code or Codex; Claude Code on Windows needs `cmd /c` in front of npx */
export function freshCommandEntry(app: CommandApp, e: Pick<SetupEnv, "platform" | "npx">, env: Record<string, string>, version = ENGINE_VERSION): LaunchEntry {
  if (app.bin === "claude" && e.platform === "win32") return { command: "cmd", args: ["/c", "npx", "-y", mcpPackage(version)], env };
  return launch(e, env, version);
}

/** Arguments for `claude mcp add` / `codex mcp add` with this entry, and for removing the old one first. */
export function commandArgs(app: CommandApp, entry: LaunchEntry): { add: string[]; remove: string[] } {
  const pairs = Object.entries(entry.env).map(([k, v]) => `${k}=${v}`);
  if (app.bin === "claude") {
    return {
      add: ["mcp", "add", "acepaste-ingress", "--scope", "user", ...pairs.flatMap((p) => ["-e", p]), "--", entry.command, ...entry.args],
      remove: ["mcp", "remove", "acepaste-ingress", "--scope", "user"],
    };
  }
  return {
    add: ["mcp", "add", "acepaste-ingress", ...pairs.flatMap((p) => ["--env", p]), "--", entry.command, ...entry.args],
    remove: ["mcp", "remove", "acepaste-ingress"],
  };
}

/** The acepaste-ingress entry Claude Code (~/.claude.json, user scope) or Codex (~/.codex/config.toml) already has. */
/** where Claude Code (user scope) or Codex keeps the entry its `mcp add` writes */
export function commandConfigPath(app: CommandApp, e: SetupEnv): string {
  return app.bin === "claude" ? join(e.home, ".claude.json") : join(e.env.CODEX_HOME || join(e.home, ".codex"), "config.toml");
}

/** an entry read from Claude Code or Codex, as the command, arguments and settings `mcp add` takes back */
function asLaunchEntry(u: Record<string, unknown>): LaunchEntry {
  return { command: String(u.command), args: (Array.isArray(u.args) ? u.args : []).map(String), env: Object.fromEntries(Object.entries((u.env && typeof u.env === "object" ? u.env : {}) as Record<string, unknown>).map(([k, v]) => [k, String(v)])) };
}

export function existingCommandEntry(app: CommandApp, e: SetupEnv): { found: false } | { found: true; entry: unknown } | { unreadable: string } {
  const p = commandConfigPath(app, e);
  if (app.bin === "claude") {
    if (!existsSync(p)) return { found: false };
    try {
      const had = JSON.parse(readFileSync(p, "utf8"))?.mcpServers?.["acepaste-ingress"];
      return had === undefined ? { found: false } : { found: true, entry: had };
    } catch (err) { return { unreadable: `can't read ${p} (${(err as Error).message})` }; }
  }
  if (!existsSync(p)) return { found: false };
  try {
    const had = codexTomlEntry(readFileSync(p, "utf8"));
    return had === undefined ? { found: false } : { found: true, entry: had };
  } catch (err) { return { unreadable: `can't read the acepaste-ingress entry in ${p} (${(err as Error).message}); update it by hand` }; }
}

/** bracket depth of a TOML value so far, outside strings and comments: > 0 means the value goes on to the next line */
function tomlDepth(v: string): number {
  let d = 0, q: string | undefined;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (q) { if (q === '"' && c === "\\") i++; else if (c === q) q = undefined; continue; }
    if (c === '"' || c === "'") q = c;
    else if (c === "#") { const e = v.indexOf("\n", i); if (e < 0) break; i = e; }
    else if (c === "[" || c === "{") d++;
    else if (c === "]" || c === "}") d--;
  }
  return d;
}

/**
 * One TOML value (string, number, boolean, array, inline table) as JSON text, read outside strings: comments dropped,
 * 'literal strings' turned into JSON strings, bare keys in inline tables quoted, trailing commas dropped.
 * Multi-line strings and dates are refused: the caller reports the entry as unreadable and leaves it alone.
 */
export function tomlValueToJson(v: string): string {
  let o = "", i = 0;
  while (i < v.length) {
    const c = v[i];
    if (c === '"') {
      if (v.startsWith('"""', i)) throw new Error("multi-line strings aren't supported");
      let j = i + 1;
      while (j < v.length && v[j] !== '"') j += v[j] === "\\" ? 2 : 1;
      if (j >= v.length) throw new Error("a string isn't closed");
      o += v.slice(i, j + 1); i = j + 1; continue;
    }
    if (c === "'") {
      if (v.startsWith("'''", i)) throw new Error("multi-line strings aren't supported");
      const j = v.indexOf("'", i + 1);
      if (j < 0) throw new Error("a string isn't closed");
      o += JSON.stringify(v.slice(i + 1, j)); i = j + 1; continue;
    }
    if (c === "#") { const e = v.indexOf("\n", i); i = e < 0 ? v.length : e; continue; }
    if (/[A-Za-z0-9_+-]/.test(c)) {
      let j = i;
      while (j < v.length && /[A-Za-z0-9_.+:-]/.test(v[j])) j++;
      const word = v.slice(i, j);
      let k = j;
      while (k < v.length && (v[k] === " " || v[k] === "\t")) k++;
      if (v[k] === "=") { o += JSON.stringify(word) + ":"; i = k + 1; continue; }
      if (/^\d{4}-\d\d-\d\d/.test(word)) throw new Error("dates aren't supported");
      o += /^[+-]?\d[\d_]*(\.[\d_]+)?([eE][+-]?\d+)?$/.test(word) ? word.replace(/_/g, "").replace(/^\+/, "") : word;
      i = j; continue;
    }
    if (c === "]" || c === "}") o = o.replace(/,\s*$/, "");
    o += /\s/.test(c) ? " " : c; i++;
  }
  return o;
}

/** Just enough TOML for one [mcp_servers.acepaste-ingress] table: command, args, and env inline, dotted or as its own table. */
export function codexTomlEntry(text: string): Record<string, unknown> | undefined {
  const NAME = String.raw`(?:acepaste-ingress|"acepaste-ingress"|'acepaste-ingress')`;
  const head = new RegExp(String.raw`^\s*\[\s*mcp_servers\s*\.\s*${NAME}\s*\]\s*(#.*)?$`);
  const envHead = new RegExp(String.raw`^\s*\[\s*mcp_servers\s*\.\s*${NAME}\s*\.\s*env\s*\]\s*(#.*)?$`);
  const lines = text.split(/\r?\n/);
  let mode: "out" | "main" | "env" = "out", seen = false;
  const out: Record<string, unknown> = {}, env: Record<string, string> = {};
  for (let n = 0; n < lines.length; n++) {
    const line = lines[n];
    if (head.test(line)) { mode = "main"; seen = true; continue; }
    if (envHead.test(line)) { mode = "env"; seen = true; continue; }
    if (/^\s*\[/.test(line)) { mode = "out"; continue; }
    if (mode === "out" || !line.trim() || /^\s*#/.test(line)) continue;
    const m = line.match(/^\s*("[^"]+"|'[^']+'|[\w.-]+)\s*=\s*(.*)$/);
    if (!m) throw new Error(`can't read the line "${line.trim()}"`);
    let raw = m[2];
    while (tomlDepth(raw) > 0 && n + 1 < lines.length) raw += "\n" + lines[++n];
    if (tomlDepth(raw) !== 0) throw new Error(`the value of ${m[1]} isn't closed`);
    const key = m[1].replace(/^["']|["']$/g, "");
    const val: unknown = JSON.parse(tomlValueToJson(raw));
    if (mode === "env") env[key] = String(val);
    else if (key === "env") {
      if (!val || typeof val !== "object" || Array.isArray(val)) throw new Error("its env isn't a table");
      for (const [k, x] of Object.entries(val as Record<string, unknown>)) env[k] = String(x);
    } else if (key.startsWith("env.")) env[key.slice(4)] = String(val);
    else out[key] = val;
  }
  if (!seen) return undefined;
  if (typeof out.command !== "string") throw new Error("it has no command");
  return { ...out, env };
}

export type Runner = (bin: string, args: string[]) => { status: number | null; stderr: string };

/**
 * On Windows the commands are .cmd shims, which run through cmd.exe. cmd.exe changes %NAME% and " even inside quotes,
 * so a value holding either can't be passed safely: setup refuses it and says to add Ingress by hand.
 */
export function windowsUnsafe(args: string[]): string | undefined {
  return args.find((a) => /[%"\r\n]/.test(a));
}

export function defaultRunner(platform: NodeJS.Platform = process.platform): Runner {
  // quoted for cmd.exe when it holds a space or a character cmd.exe treats specially outside quotes
  const q = (a: string) => /[\s&|<>^(),;=!]/.test(a) ? `"${a}"` : a;
  return (bin, a) => {
    if (platform === "win32") {
      const bad = windowsUnsafe(a);
      if (bad !== undefined) return { status: null, stderr: `the value ${JSON.stringify(bad)} has a % sign, a quote or a line break, which cmd.exe would change; add Ingress by hand` };
    }
    const r = platform === "win32"
      ? spawnSync([bin, ...a.map(q)].join(" "), { shell: true, encoding: "utf8" })
      : spawnSync(bin, a, { encoding: "utf8" });
    return { status: r.status, stderr: (r.stderr || (r.error ? String(r.error.message) : "")).toString() };
  };
}

/** the active signing key's private file in the default key folder, if there is one */
export function activeKeyPath(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const dir = defaultKeyDir(env);
  const ring = join(dir, "keyring.json");
  if (!existsSync(ring)) return undefined;
  try {
    const kid = readKeyring(ring).active;
    const p = kid ? join(dir, `signing-${kid}.key`) : undefined;
    return p && existsSync(p) ? p : undefined;
  } catch { return undefined; }
}

export interface SetupOptions { yes?: boolean; dryRun?: boolean; only?: SetupAppId[]; noKey?: boolean; json?: boolean }

export function parseSetupArgs(a: string[]): SetupOptions & { help?: boolean; error?: string } {
  const o: SetupOptions & { help?: boolean; error?: string } = {};
  for (const x of a) {
    if (x === "--yes" || x === "-y") o.yes = true;
    else if (x === "--dry-run") o.dryRun = true;
    else if (x === "--no-key") o.noKey = true;
    else if (x === "--json") o.json = true;
    else if (x === "--help" || x === "-h") o.help = true;
    else if (x.startsWith("--only=")) {
      const ids = x.slice(7).split(",").map((s) => s.trim()).filter(Boolean);
      const bad = ids.filter((i) => !SETUP_APP_IDS.includes(i as SetupAppId));
      if (bad.length) o.error = `unknown app: ${bad.join(", ")}`;
      o.only = ids as SetupAppId[];
    } else o.error = `unknown option: ${x}`;
  }
  return o;
}

export interface SetupResult { app: SetupAppId; name: string; where: string; outcome: "added" | "upgraded" | "already set up" | "left as it is" | "skipped" | "failed"; detail?: string; backup?: string; restart: string }

export interface SetupIo {
  log: (line: string) => void;
  /** ask a yes/no question; absent when there is no terminal to ask in */
  ask?: (question: string) => Promise<boolean>;
  run: Runner;
  /** the active signing key, if there is one */
  existingKey: () => string | undefined;
  /** make a new signing key and return its private file */
  makeKey: () => string;
  now?: () => Date;
}

export interface SetupOutcome { exitCode: number; wrote: boolean; keyPath?: string; results: SetupResult[] }

const STATE_WORD: Record<FileState, string> = { add: "add Ingress", upgrade: `upgrade your acepaste-ingress entry to ${ENGINE_VERSION}, keeping its settings`, unchanged: "already set up", custom: "has an acepaste-ingress entry that doesn't run the npm package; left as it is", unreadable: "skip" };

/**
 * one app's part of the plan: a settings file (file) or a command (entry; had = there is an entry to remove first,
 * old = that entry, put back if adding the new one fails); repaired = its npx path no longer existed and is replaced
 */
interface AppPlan { app: SetupApp; state: FileState; file?: FilePlan; entry?: LaunchEntry; had?: boolean; old?: LaunchEntry; repaired?: boolean; reason?: string }

function planApp(a: SetupApp, e: SetupEnv, env: Record<string, string>): AppPlan {
  if (a.kind === "file") {
    const f = planFile(a, serverEntry(a, env, e), e.exists ?? existsSync);
    return { app: a, state: f.state, file: f, repaired: f.repaired };
  }
  const fresh = freshCommandEntry(a, e, env);
  const x = existingCommandEntry(a, e);
  if ("unreadable" in x) return { app: a, state: "unreadable", had: true, reason: x.unreadable };
  if (!x.found) return { app: a, state: "add", entry: fresh, had: false };
  const ex = e.exists ?? existsSync;
  const u = upgradeEntry(x.entry, fresh as LaunchEntry & Record<string, unknown>, ex);
  if (u === "custom") return { app: a, state: "custom", had: true };
  const same = JSON.stringify(u) === JSON.stringify({ ...fresh, ...(x.entry as object) });
  return { app: a, state: same ? "unchanged" : "upgrade", entry: asLaunchEntry(u), had: true, old: asLaunchEntry(x.entry as Record<string, unknown>), repaired: !same && u.command !== (x.entry as Record<string, unknown>).command };
}

function planLine(p: AppPlan): string {
  const where = p.app.kind === "file" ? p.app.path : `\`${p.app.bin} mcp add\``;
  const reason = p.file ? p.file.reason : p.reason;
  const comments = p.file?.commentsDropped && p.file.next ? "; its comments are kept only in the backup" : "";
  const repaired = p.repaired ? "; its npx path no longer exists, so it is pointed at this machine's npx" : "";
  return `  ${p.app.name.padEnd(15)} ${where}  (${STATE_WORD[p.state]}${p.state === "unreadable" ? `: ${reason}` : ""}${repaired}${comments})`;
}

/**
 * Claude Code and Codex: back up their settings file, remove the old entry, add the new one. If removing fails nothing
 * changed; if adding fails the old entry is added back, and if even that fails the backup holds it.
 */
function runCommandApp(p: AppPlan & { app: CommandApp }, e: SetupEnv, io: SetupIo): Pick<SetupResult, "outcome" | "detail" | "backup"> {
  const c = commandArgs(p.app, p.entry!);
  const first = (r: { status: number | null; stderr: string }) => r.stderr.trim().split("\n")[0] || `exit ${r.status}`;
  if (e.platform === "win32") {
    const bad = windowsUnsafe(c.add);
    if (bad !== undefined) return { outcome: "failed", detail: `the value ${JSON.stringify(bad)} has a % sign, a quote or a line break, which cmd.exe would change; nothing was changed, add Ingress by hand` };
  }
  let backup: string | undefined;
  const conf = commandConfigPath(p.app, e);
  if (p.had && existsSync(conf)) {
    try { backup = backupFile(conf, io.now?.()); } catch (err) { return { outcome: "failed", detail: `couldn't back up ${conf} (${(err as Error).message}); nothing was changed` }; }
  }
  if (p.had) {
    const r = io.run(p.app.bin, c.remove);
    if (r.status !== 0) return { outcome: "failed", detail: `couldn't remove the old entry (${first(r)}); nothing was changed`, backup };
  }
  const r = io.run(p.app.bin, c.add);
  if (r.status === 0) return { outcome: p.state === "add" ? "added" : "upgraded", backup };
  if (!p.old) return { outcome: "failed", detail: first(r), backup };
  const back = io.run(p.app.bin, commandArgs(p.app, p.old).add);
  return back.status === 0
    ? { outcome: "failed", detail: `${first(r)}; your old entry was put back`, backup }
    : { outcome: "failed", detail: `${first(r)}; your old entry couldn't be put back either (${first(back)}) — it is in the backup`, backup };
}

export async function runSetup(o: SetupOptions, e: SetupEnv, io: SetupIo): Promise<SetupOutcome> {
  const log = io.log;
  const apps = detectApps(e, o.only);
  if (!apps.length) {
    log(o.only ? `None of these apps was found on this machine: ${o.only.join(", ")}.` : "No AI app that can run MCP servers was found on this machine (looked for Claude Code, Codex, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed and Cline).");
    log("For another app, the setup builder at https://acepaste.xyz/ingress/#install writes its settings for you.");
    return { exitCode: 1, wrote: false, results: [] };
  }
  const existing = o.noKey ? undefined : io.existingKey();
  // planned with the key new entries will get; entries that are already there keep their own key and settings
  const pending = o.noKey ? undefined : existing ?? join(defaultKeyDir(e.env), "signing-<new>.key");
  let plans = apps.map((a) => planApp(a, e, ingressEnv(e.home, pending)));
  const needKey = !o.noKey && !existing && plans.some((p) => p.state === "add");
  log(o.noKey ? "Signing key: none (--no-key): new entries leave receipts unsigned."
    : !plans.some((p) => p.state === "add") ? "Signing key: each entry keeps the one it has."
    : existing ? `Signing key for new entries: ${existing} (your active key)`
    : `Signing key for new entries: a new one, made in ${defaultKeyDir(e.env)}`);
  log("");
  log("Ingress setup will change:");
  for (const p of plans) log(planLine(p));
  log("");
  const work = plans.filter((p) => p.state === "add" || p.state === "upgrade");
  if (o.dryRun) { log("Dry run: nothing was written."); return { exitCode: 0, wrote: false, results: [] }; }
  if (!work.length) { log("Nothing to change."); return { exitCode: 0, wrote: false, results: plans.map((p) => quiet(p)) }; }
  if (!o.yes) {
    if (!io.ask) { log("Nothing was written. Run `ingress setup --yes` to write these, or run it in a terminal to be asked."); return { exitCode: 0, wrote: false, results: [] }; }
    if (!(await io.ask("Go ahead? [y/N] "))) { log("Nothing was written."); return { exitCode: 0, wrote: false, results: [] }; }
  }

  const keyPath = needKey ? io.makeKey() : existing;
  if (needKey && keyPath) log(`Made a signing key: ${keyPath}`);
  if (needKey) plans = apps.map((a) => planApp(a, e, ingressEnv(e.home, keyPath)));
  const results: SetupResult[] = [];
  for (const p of plans) {
    const a = p.app, where = a.kind === "file" ? a.path : `${a.bin} mcp add`;
    const base = { app: a.id, name: a.name, where, restart: a.restart };
    if (p.state === "unreadable") { results.push({ ...base, outcome: "skipped", detail: p.file ? p.file.reason : p.reason }); continue; }
    if (p.state === "unchanged" || p.state === "custom") { results.push(quiet(p)); continue; }
    if (p.app.kind === "command") {
      const r = runCommandApp(p as AppPlan & { app: CommandApp }, e, io);
      results.push({ ...base, ...r });
      continue;
    }
    const f = p.file!;
    try {
      const backup = applyFile(f, io.now?.());
      results.push({ ...base, outcome: p.state === "add" ? "added" : "upgraded", backup, detail: f.commentsDropped ? "its comments are kept only in the backup" : undefined });
    } catch (err) {
      results.push({ ...base, outcome: "failed", detail: (err as Error).message });
    }
  }
  log("");
  for (const r of results) {
    log(`  ${r.outcome === "failed" ? "FAILED " : r.outcome === "skipped" ? "skipped" : "ok     "} ${r.name}: ${r.outcome}${r.detail ? ` (${r.detail})` : ""}${r.backup ? `; the old file is at ${r.backup}` : ""}`);
  }
  const done = results.filter((r) => r.outcome === "added" || r.outcome === "upgraded");
  if (done.length) {
    log("");
    log("Next:");
    for (const r of done) log(`  ${r.name}: ${r.restart}.`);
    log("  Then ask your agent: \"run ingress_status\".");
  }
  return { exitCode: results.some((r) => r.outcome === "failed") ? 1 : 0, wrote: true, keyPath, results };
}

function quiet(p: AppPlan): SetupResult {
  const a = p.app;
  return { app: a.id, name: a.name, where: a.kind === "file" ? a.path : `${a.bin} mcp add`, restart: a.restart,
    outcome: p.state === "custom" ? "left as it is" : p.state === "unreadable" ? "skipped" : "already set up" };
}
