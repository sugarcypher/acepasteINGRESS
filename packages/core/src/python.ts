/**
 * Python source and compiled Python (0.14, advisory A5).
 *
 * Two questions, asked of files an agent is about to read, run or install:
 *
 * 1. Source (.py). Does it do what malware does? Most of what Python can do is ordinary: packages import
 *    subprocess, ctypes, pickle and base64 every day. So a lone import is a note, never an alarm. What is flagged
 *    is a combination with a purpose: decoded data run as code, a downloaded module loaded, a socket handed to a
 *    shell, shellcode put in executable memory, credentials read and sent, a shell command built from input that
 *    arrived over the network, a setup.py that reaches the network at install time.
 *
 * 2. Compiled Python (.pyc). Does each .pyc still say what its .py says? Python runs the .pyc when its header
 *    matches the source (a timestamp and size, or a hash of the source), and never looks at the code inside
 *    again. So a .pyc rewritten with its header kept runs code nobody reviewed. The check:
 *      - hash-based .pyc: the SipHash of the source is computed here and compared with the header (exact);
 *      - timestamp .pyc: the header is compared with the source's modification time and size; when they match
 *        (Python will load it), the source is compiled again by a local Python of the same version and the two
 *        code objects are compared. Without that interpreter the answer is "could not be compared", never "ok";
 *      - a .pyc with no .py: in __pycache__ it is left over and Python does not import it; beside where the .py
 *        would be (the legacy layout) Python imports it, and nobody can read it as source.
 *
 * Nothing here makes a network request. A local Python interpreter is started only to compile source and read a
 * .pyc's code object (marshal); no code from either file is run. marshal is not safe against crafted input, so
 * that reading happens in a separate, isolated process (-I), and a crash there is reported as "could not be
 * compared", never as a match.
 */
import { execFile } from "node:child_process";
import { existsSync, lstatSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, join, relative, sep } from "node:path";

export type PySeverity = "high" | "review" | "info";

export interface PyFinding {
  /** stable rule id, e.g. "python.exec-decoded" */
  id: string;
  severity: PySeverity;
  title: string;
  /** 1-based */
  line: number;
  evidence: string;
}

// ---------------------------------------------------------------- lexing

export interface MaskedPython {
  /** the source with comments blanked and every string literal replaced, same length and same line breaks */
  code: string;
  /** string literals: their text (without quotes) and where they stood */
  strings: Array<{ text: string; start: number; end: number; fstring: boolean }>;
}

/**
 * Blank comments and replace string literals, keeping every offset and line break, so rules match code and not
 * docstrings, and a finding's line is the source's line. A literal becomes `S` (or `F` for an f-string, which
 * carries values) followed by spaces.
 */
export function maskPython(src: string): MaskedPython {
  const out: string[] = [];
  const strings: MaskedPython["strings"] = [];
  const n = src.length;
  let i = 0;
  const blank = (from: number, to: number) => { for (let k = from; k < to; k++) out.push(src[k] === "\n" ? "\n" : " "); };
  while (i < n) {
    const c = src[i];
    if (c === "#") { const e = src.indexOf("\n", i); const j = e < 0 ? n : e; blank(i, j); i = j; continue; }
    // a string prefix (r, b, u, f, rb, br, fr, rf, t) directly before a quote, not inside an identifier
    let q = i, prefix = "";
    if (/[rRbBuUfFtT]/.test(c) && (i === 0 || !/[\w]/.test(src[i - 1]))) {
      const m = /^[rRbBuUfFtT]{1,2}(?=["'])/.exec(src.slice(i, i + 3));
      if (m) { prefix = m[0]; q = i + prefix.length; }
    }
    const qc = src[q];
    if ((qc === '"' || qc === "'") && (q > i || c === qc)) {
      const triple = src.startsWith(qc.repeat(3), q);
      const open = triple ? 3 : 1;
      let j = q + open, text = "";
      while (j < n) {
        if (src[j] === "\\" && j + 1 < n) { text += src[j] + src[j + 1]; j += 2; continue; }
        if (triple ? src.startsWith(qc.repeat(3), j) : src[j] === qc) break;
        if (!triple && src[j] === "\n") break;
        text += src[j]; j++;
      }
      const end = Math.min(n, j + (j < n && src[j] !== "\n" ? open : 0));
      const fstring = /[fFtT]/.test(prefix);
      strings.push({ text, start: i, end, fstring });
      out.push(fstring ? "F" : "S");
      blank(i + 1, end);
      i = end;
      continue;
    }
    out.push(c);
    i++;
  }
  return { code: out.join(""), strings };
}

function lineAt(src: string, offset: number): number {
  let line = 1;
  for (let k = 0; k < offset && k < src.length; k++) if (src.charCodeAt(k) === 10) line++;
  return line;
}

const EVIDENCE_MAX = 160;
function evidenceAt(src: string, offset: number): string {
  const s = src.lastIndexOf("\n", offset - 1) + 1;
  const e = src.indexOf("\n", offset);
  return src.slice(s, e < 0 ? src.length : e).trim().replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, "?").slice(0, EVIDENCE_MAX);
}

// ---------------------------------------------------------------- source rules

/** what decodes hidden data: base64 and friends, compression, hex, rot13, marshal */
const DECODER = String.raw`(?:base64\.(?:b64|b32|b16|b85|a85|urlsafe_b64|standard_b64|decode)\w*|b64decode|b32decode|b85decode|a85decode|(?:zlib|lzma|bz2|gzip)\.decompress|binascii\.(?:unhexlify|a2b_\w+)|bytes\.fromhex|codecs\.decode|marshal\.loads)`;
/** the decoders that hide text (not marshal, which reads compiled code from files in every importer) */
const HIDING_DECODER = String.raw`(?:base64\.(?:b64|b32|b16|b85|a85|urlsafe_b64|standard_b64|decode)\w*|b64decode|b32decode|b85decode|a85decode|(?:zlib|lzma|bz2|gzip)\.decompress|binascii\.(?:unhexlify|a2b_\w+)|bytes\.fromhex|codecs\.decode)`;
/** a call that runs code given as data */
const RUNS_CODE = String.raw`(?<![\w.])(?:builtins\.)?(?:exec|eval)\s*\(`;
const NETWORK_IN = /\b(?:urllib\.request\.urlopen|urlopen|urlretrieve|requests\.(?:get|post|request|Session)|httpx\.(?:get|post|Client|AsyncClient)|http\.client\.HTTPS?Connection|urllib3\.\w+|aiohttp\.ClientSession|\.recv\s*\(|\.recvfrom\s*\()/;
const NETWORK_OUT = /\b(?:requests\.(?:post|put)|httpx\.(?:post|put)|urlopen\s*\([^)\n]*data\s*=|smtplib\.SMTP|\.sendall\s*\(|\.send\s*\(|\bftplib\b|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org)/;
/** input from outside the program: the network, a web request, the user */
const UNTRUSTED_EXPR = String.raw`(?:request\.(?:args|form|values|GET|POST|data|json|get_json|query_params|headers|cookies)\b|[\w.]*\.recv(?:from)?\s*\(|(?<![\w.])input\s*\(|sys\.stdin\.read(?:line|lines)?\s*\(|urlopen\s*\(|requests\.(?:get|post)\s*\()`;
/** network bytes: what unpickling must not be handed */
const NETWORK_BYTES = String.raw`(?:[\w.]*\.recv(?:from)?\s*\(|urlopen\s*\([^\n]*\.read\s*\(|requests\.\w+\s*\([^\n]*\.content\b|request\.(?:data|get_data|files)\b)`;
/** credential stores malware reads (not the ones packaging tools use for their own uploads) */
const CRED_PATHS = /(?:\.ssh\/id_\w+|\.aws\/credentials|\.git-credentials|\/Login Data\b|\/Local State\b|(?:Default|Network|Profile \d+)[\\/]+Cookies\b|cookies\.sqlite|wallet\.dat|\.config\/gcloud|Local Storage[\\/]+leveldb|login\.keychain|\.kube\/config)/;

/** names assigned from an expression matching `expr`, in the same file */
function namesFrom(code: string, expr: string): Set<string> {
  const out = new Set<string>();
  for (const m of code.matchAll(new RegExp(String.raw`^[ \t]*(\w+)(?:\s*:\s*[\w\[\]., ]+)?\s*=\s*[^\n]*` + expr, "gm"))) out.add(m[1]);
  return out;
}

/** the argument text of a call whose name ends at `open` (the offset of its "("), up to the closing parenthesis */
function callArgs(code: string, open: number): string {
  let depth = 0;
  for (let k = open; k < code.length && k < open + 2000; k++) {
    if (code[k] === "(") depth++;
    else if (code[k] === ")" && --depth === 0) return code.slice(open + 1, k);
  }
  return code.slice(open + 1, open + 400);
}

const mentions = (args: string, names: Set<string>) => [...names].some((n) => new RegExp(String.raw`(?<![\w.])` + n + String.raw`\b`).test(args));

/**
 * Rules over one Python source file. `name` is the file's path (only its base name matters: setup.py runs at
 * install time). Notes (`info`) mark what deserves a reader's eye and decide nothing; `review` and `high` are the
 * alarms.
 */
export function scanPythonSource(src: string, name = ""): PyFinding[] {
  if (src.length > 4_000_000) return [];
  const { code, strings } = maskPython(src);
  const out: PyFinding[] = [];
  const seen = new Set<string>();
  const add = (id: string, severity: PySeverity, title: string, offset: number) => {
    if (seen.has(id)) return;
    seen.add(id);
    out.push({ id, severity, title, line: lineAt(src, offset), evidence: evidenceAt(src, offset) });
  };
  const at = (re: RegExp): number => { const m = re.exec(code); return m ? m.index : -1; };
  const has = (re: RegExp) => re.test(code);
  const strText = strings.map((s) => s.text).join("\n");

  // 1. decoded data run as code, directly or through a name assigned from a decoder in the same file
  let o = at(new RegExp(RUNS_CODE + String.raw`\s*(?:compile\s*\(\s*)?(?:[\w.]+\.)?` + DECODER));
  if (o < 0) o = at(new RegExp(String.raw`types\.FunctionType\s*\(\s*marshal\.loads`));
  if (o < 0) o = at(new RegExp(RUNS_CODE + String.raw`\s*(?:compile\s*\()?\s*__import__\s*\(\s*S\s*\)\s*\.\s*(?:b64decode|decompress|loads)`));
  if (o < 0) {
    // marshal.loads of a file's bytes, then exec, is what every importer does (zipimport): through a name, only
    // the decoders that hide text count
    const decodedNames = new Set<string>();
    for (const m of code.matchAll(new RegExp(String.raw`^[ \t]*(\w+)\s*=\s*[^\n]*` + HIDING_DECODER, "gm"))) decodedNames.add(m[1]);
    for (const nm of decodedNames) {
      const r = new RegExp(RUNS_CODE + String.raw`\s*(?:compile\s*\(\s*)?` + nm + String.raw`\b`);
      const k = at(r);
      if (k >= 0) { o = k; break; }
    }
  }
  if (o >= 0) add("python.exec-decoded", "high", "runs decoded data as code (exec/eval of base64, compressed, hex or marshalled bytes)", o);

  // 2. code fetched over the network and run, or loaded as a module
  const runs = new RegExp(RUNS_CODE).exec(code);
  const loadsModule = /\b(?:exec_module|spec_from_loader|module_from_spec|sys\.meta_path\.(?:append|insert)|types\.ModuleType)\b/.exec(code);
  const fetch = NETWORK_IN.exec(code);
  if (fetch && (new RegExp(RUNS_CODE + String.raw`[^\n]*(?:urlopen|requests\.get|httpx\.get|\.read\(\)|\.text\b|\.content\b)`).test(code)))
    add("python.download-exec", "high", "runs code it downloads (exec/eval of a fetched response)", at(new RegExp(RUNS_CODE)));
  else if (fetch && loadsModule && /\b(?:urlopen|urlretrieve|requests\.get|httpx\.get)\b/.test(code) && /https?:\/\//.test(strText) && runs)
    add("python.remote-module", "high", "loads a module from a URL (fetches source and executes it as a module)", loadsModule.index);

  // 3. reverse shell: a connected socket handed to a shell or a process
  // (a shell named in a string, and the socket's descriptor put on the shell's input or output: tests that only
  // open sockets and start processes are not this)
  const shellNamed = /(?:^|[\/\s"'])(?:ba|z|k|da)?sh\b|\/bin\/sh\b|cmd(?:\.exe)?\b|powershell/i.test(strText);
  if (shellNamed && has(/\bsocket\.socket\b/) && has(/\.connect\s*\(/) && (has(/\bos\.dup2\s*\(\s*[\w.]+\.fileno\s*\(\s*\)\s*,\s*[012]\s*\)/) || has(/\bpty\.spawn\s*\(/) || has(/\bsubprocess\.\w+\s*\([^)]*std(?:in|out)\s*=\s*[\w.]+\.fileno\(\)/)))
    add("python.reverse-shell", "high", "reverse shell: a socket connected out and a shell or process attached to it", at(/\bsocket\.socket\b/));

  // 4. shellcode loader: executable memory filled through ctypes
  if (has(/\bctypes\b/) && (has(/\bVirtualAlloc(?:Ex)?\b/) && has(/\b(?:RtlMoveMemory|memmove|WriteProcessMemory)\b/) && has(/\b(?:CreateThread|CreateRemoteThread|CFUNCTYPE)\b/)
    || has(/\bmmap\.mmap\s*\([^)]*PROT_EXEC/) && has(/\bCFUNCTYPE\b/)))
    add("python.shellcode-loader", "high", "puts bytes into executable memory and calls them (ctypes shellcode loader)", at(/\b(?:VirtualAlloc|mmap\.mmap)\b/));

  // 5. credentials read and sent
  // only path-like strings count: documentation that names a credential file is not code that reads it
  const pathLike = strings.find((s) => s.text.length < 260 && (s.text.match(/\s/g) ?? []).length <= 3 && CRED_PATHS.test(s.text));
  if (pathLike && NETWORK_OUT.test(code + "\n" + strText))
    add("python.credential-exfil", "high", `reads stored credentials (${CRED_PATHS.exec(pathLike.text)![0]}) and sends data over the network`, pathLike.start);

  // 6. a long encoded blob next to something that runs code
  const blob = strings.find((s) => s.text.length >= 1000 && /^[A-Za-z0-9+/=\s\\n]+$/.test(s.text) && !/^\s*$/.test(s.text));
  if (blob && (runs || has(/\bmarshal\.loads\b/) || has(/\bcompile\s*\(/)) && has(new RegExp(DECODER)))
    add("python.encoded-blob-exec", "high", `a ${blob.text.length}-character encoded blob decoded in a file that runs code from data`, blob.start);

  // 7. a shell command built from input that came from outside
  // (the command's own text holds the outside value, directly or through a name assigned from it; a shell runs it)
  const untrustedNames = namesFrom(code, UNTRUSTED_EXPR);
  const untrustedDirect = new RegExp(UNTRUSTED_EXPR);
  for (const m of code.matchAll(/\b(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|check_call|getoutput|getstatusoutput)|commands\.getoutput)\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const args = callArgs(code, open);
    const viaShell = /\bos\.(?:system|popen)|getoutput|getstatusoutput/.test(m[0]) || /shell\s*=\s*True/.test(args);
    if (!viaShell) continue;
    const fparts = strings.filter((s) => s.fstring && s.start > open && s.start < open + args.length + 1).map((s) => s.text).join(" ");
    if (untrustedDirect.test(args) || mentions(args, untrustedNames) || mentions(fparts.replace(/[^{}]*\{([^{}]*)\}[^{}]*/g, " $1 "), untrustedNames)) {
      add("python.shell-from-input", "review", "runs a shell command built from input that came from the network, a web request or the user", m.index);
      break;
    }
  }

  // 8. unpickling data that arrived over the network (directly, or through a name assigned from it)
  const netNames = namesFrom(code, NETWORK_BYTES);
  for (const m of code.matchAll(/\b(?:pickle|cPickle|dill|_pickle|marshal)\.loads?\s*\(/g)) {
    const args = callArgs(code, m.index + m[0].length - 1);
    if (new RegExp(NETWORK_BYTES).test(args) || mentions(args, netNames)) {
      add("python.unpickle-network", "review", "unpickles data received over the network (unpickling runs code)", m.index);
      break;
    }
  }

  // 9. install-time network: setup.py runs when the package is installed
  if (/(?:^|[\\/])setup\.py$/.test(name)) {
    const net = /\b(?:urlopen|urlretrieve|requests\.\w+|httpx\.\w+|socket\.socket)\s*\(/.exec(code);
    const shellNet = /\b(?:os\.system|subprocess\.\w+)\s*\(/.test(code) && /\b(?:curl|wget)\b/.test(strText);
    if (net || shellNet) add("python.setup-network", "review", "setup.py reaches the network when the package is installed", net?.index ?? at(/\b(?:os\.system|subprocess\.\w+)\s*\(/));
  }

  // notes: capabilities worth a reader's eye, deciding nothing
  const imports = (mods: string) => new RegExp(String.raw`^[ \t]*(?:import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*(?:${mods})\b|from[ \t]+(?:${mods})\b)`, "m");
  for (const [re, id, what] of [
    [imports("ctypes"), "python.import-ctypes", "imports ctypes (calls native code)"],
    [imports("marshal"), "python.import-marshal", "imports marshal (reads code objects)"],
    [imports("pickle|cPickle|dill|shelve"), "python.import-pickle", "imports pickle or a relative (unpickling runs code)"],
    [new RegExp(RUNS_CODE), "python.dynamic-exec", "uses exec or eval"],
  ] as Array<[RegExp, string, string]>) {
    const m = re.exec(code);
    if (m && !out.some((f) => f.severity !== "info" && (id === "python.dynamic-exec" ? /exec|download|blob/.test(f.id) : false))) add(id, "info", what, m.index);
  }
  return out;
}

export const isPythonAlarm = (f: PyFinding) => f.severity !== "info";

// ---------------------------------------------------------------- .pyc

/** the CPython minor version a magic number belongs to (ranges from Lib/importlib/_bootstrap_external.py and pycore_magic_number.h) */
export function pythonVersionForMagic(magic: number): string | undefined {
  const ranges: Array<[number, number, string]> = [
    [3320, 3351, "3.5"], [3360, 3379, "3.6"], [3390, 3399, "3.7"], [3400, 3419, "3.8"], [3420, 3429, "3.9"],
    [3430, 3449, "3.10"], [3450, 3499, "3.11"], [3500, 3549, "3.12"], [3550, 3599, "3.13"], [3600, 3649, "3.14"], [3650, 3699, "3.15"],
  ];
  return ranges.find(([a, b]) => magic >= a && magic <= b)?.[2];
}

export interface PycHeader {
  /** the 16-bit number in the first two bytes */
  magic: number;
  /** the four magic bytes, hex */
  magicHex: string;
  version?: string;
  mode: "timestamp" | "hash-checked" | "hash-unchecked";
  /** timestamp mode */
  mtime?: number;
  size?: number;
  /** hash mode: the source hash in the header, hex */
  sourceHash?: string;
}

/** PEP 552 header (Python 3.7 and later; 3.3 to 3.6 have mtime and size with no flags word). */
export function parsePycHeader(bytes: Uint8Array): PycHeader | undefined {
  if (bytes.length < 12 || bytes[2] !== 0x0d || bytes[3] !== 0x0a) return undefined;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint16(0, true);
  const version = pythonVersionForMagic(magic);
  const magicHex = Buffer.from(bytes.subarray(0, 4)).toString("hex");
  if (magic < 3390) return { magic, magicHex, version, mode: "timestamp", mtime: dv.getUint32(4, true), size: dv.getUint32(8, true) };
  if (bytes.length < 16) return undefined;
  const flags = dv.getUint32(4, true);
  if (flags & 1) return { magic, magicHex, version, mode: flags & 2 ? "hash-checked" : "hash-unchecked", sourceHash: Buffer.from(bytes.subarray(8, 16)).toString("hex") };
  return { magic, magicHex, version, mode: "timestamp", mtime: dv.getUint32(8, true), size: dv.getUint32(12, true) };
}

const M64 = (1n << 64n) - 1n;
const rotl = (x: bigint, b: bigint) => ((x << b) | (x >> (64n - b))) & M64;

/** SipHash-c-d with a 128-bit key (k0, k1), output as a 64-bit number */
export function siphash(k0: bigint, k1: bigint, data: Uint8Array, cRounds: number, dRounds: number): bigint {
  let v0 = k0 ^ 0x736f6d6570736575n, v1 = k1 ^ 0x646f72616e646f6dn, v2 = k0 ^ 0x6c7967656e657261n, v3 = k1 ^ 0x7465646279746573n;
  const round = () => {
    v0 = (v0 + v1) & M64; v1 = rotl(v1, 13n); v1 ^= v0; v0 = rotl(v0, 32n);
    v2 = (v2 + v3) & M64; v3 = rotl(v3, 16n); v3 ^= v2;
    v0 = (v0 + v3) & M64; v3 = rotl(v3, 21n); v3 ^= v0;
    v2 = (v2 + v1) & M64; v1 = rotl(v1, 17n); v1 ^= v2; v2 = rotl(v2, 32n);
  };
  const len = data.length, full = len - (len % 8);
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  for (let i = 0; i < full; i += 8) {
    const m = dv.getBigUint64(i, true);
    v3 ^= m;
    for (let r = 0; r < cRounds; r++) round();
    v0 ^= m;
  }
  let b = BigInt(len & 0xff) << 56n;
  for (let i = 0; i < len % 8; i++) b |= BigInt(data[full + i]) << BigInt(8 * i);
  v3 ^= b;
  for (let r = 0; r < cRounds; r++) round();
  v0 ^= b;
  v2 ^= 0xffn;
  for (let r = 0; r < dRounds; r++) round();
  return (v0 ^ v1 ^ v2 ^ v3) & M64;
}

/**
 * importlib.util.source_hash for the Python that wrote the header: SipHash keyed with the four magic bytes read as
 * a little-endian number, output little-endian. CPython 3.7 to 3.10 use SipHash-2-4 for it, 3.11 and later
 * SipHash-1-3 (pyhash.c); both are checked against real interpreters in the tests.
 */
export function pycSourceHash(magicBytes: Uint8Array, source: Uint8Array, version?: string): string {
  const key = BigInt(new DataView(magicBytes.buffer, magicBytes.byteOffset, 4).getUint32(0, true));
  const minor = version ? Number(version.split(".")[1]) : 99;
  const h = minor >= 11 ? siphash(key, 0n, source, 1, 3) : siphash(key, 0n, source, 2, 4);
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(h);
  return out.toString("hex");
}

export type PycStatus =
  | "match"            // verified: the source hash matches, or the code objects compare equal
  | "header-match"     // the timestamp header matches the source; code could not be compared here
  | "stale"            // the header does not match the source: Python recompiles and does not run this file
  | "mismatch"         // Python would run this .pyc, and it is not compiled from this .py
  | "hash-mismatch"    // checked hash differs: Python ignores the file, but it is not from this source
  | "orphan-cache"     // in __pycache__ with no .py: Python does not import it
  | "orphan-sourceless" // beside where the .py would be, with no .py: Python imports it
  | "not-pyc";

export interface PycCheck {
  pyc: string;
  source?: string;
  layout: "cache" | "legacy";
  header?: PycHeader;
  optimize: number;
  status: PycStatus;
  severity: PySeverity | "ok";
  /** one line: what was compared and how */
  how: string;
}

/** where the .py for a .pyc would be, and the optimization level its name records */
export function sourceForPyc(pyc: string): { source: string; layout: "cache" | "legacy"; optimize: number } {
  const dir = dirname(pyc), name = basename(pyc);
  if (basename(dir) === "__pycache__") {
    const m = /^(.+?)\.[a-z]+-?\d+[^.]*(?:\.opt-(\d))?\.pyc$/i.exec(name);
    const stem = m ? m[1] : name.replace(/\.pyc$/i, "").split(".")[0];
    return { source: join(dirname(dir), `${stem}.py`), layout: "cache", optimize: m?.[2] ? Number(m[2]) : 0 };
  }
  return { source: join(dir, name.replace(/\.py[co]$/i, ".py")), layout: "legacy", optimize: /\.pyo$/i.test(name) ? 1 : 0 };
}

/** compares code objects for a list of (pyc, py, optimize); run with -I so nothing from the scanned folders is imported */
const COMPARE_SCRIPT = `
import sys, json, marshal, importlib.util
for line in sys.stdin:
    item = json.loads(line)
    try:
        data = open(item["pyc"], "rb").read()
        if data[:4] != importlib.util.MAGIC_NUMBER:
            r = "magic"
        else:
            code = marshal.loads(data[16:])
            src = open(item["py"], "rb").read()
            fresh = compile(src, code.co_filename, "exec", dont_inherit=True, optimize=item["opt"])
            r = "same" if fresh == code else "different"
    except SyntaxError:
        r = "source-syntax-error"
    except Exception as e:
        r = "error:" + type(e).__name__
    sys.stdout.write(json.dumps({"i": item["i"], "r": r}) + "\\n")
    sys.stdout.flush()
`;

export type PyRunner = (python: string, args: string[], stdin: string, timeoutMs: number) => Promise<{ stdout: string; ok: boolean }>;

const defaultRunner: PyRunner = (python, args, stdin, timeoutMs) => new Promise((res) => {
  const p = execFile(python, args, { timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", PYTHONDONTWRITEBYTECODE: "1" } }, (err, stdout) => res({ stdout: String(stdout ?? ""), ok: !err }));
  p.stdin?.on("error", () => {});
  p.stdin?.end(stdin);
});

export interface PycCheckOptions {
  /** compile the source with a local Python of the same version and compare code objects (default true) */
  compile?: boolean;
  /** interpreters to try first (also INGRESS_PYTHON) */
  pythons?: string[];
  /** override for tests */
  runner?: PyRunner;
}

/** a venv or install prefix the file lives in: <prefix>/lib/python3.X/site-packages/... gives <prefix>/bin/python3.X */
function prefixInterpreters(path: string, version: string): string[] {
  const parts = path.split(sep);
  const out: string[] = [];
  for (let i = parts.length - 1; i > 0; i--) {
    if (parts[i - 1] === "lib" && parts[i] === `python${version}`) {
      const prefix = parts.slice(0, i - 1).join(sep) || sep;
      out.push(join(prefix, "bin", `python${version}`), join(prefix, "bin", "python3"), join(prefix, "bin", "python"));
    }
  }
  return out;
}

class InterpreterPool {
  private magicOf = new Map<string, Promise<string | undefined>>();
  constructor(private run: PyRunner, private explicit: string[]) {}
  private magic(python: string): Promise<string | undefined> {
    let p = this.magicOf.get(python);
    if (!p) {
      p = this.run(python, ["-I", "-c", "import importlib.util;print(importlib.util.MAGIC_NUMBER.hex())"], "", 10_000).then((r) => (r.ok ? r.stdout.trim() : undefined), () => undefined);
      this.magicOf.set(python, p);
    }
    return p;
  }
  /** an interpreter whose MAGIC_NUMBER is exactly this one */
  async find(magicHex: string, version: string | undefined, nearPath: string): Promise<string | undefined> {
    const candidates = [
      ...this.explicit,
      ...(version ? prefixInterpreters(nearPath, version) : []),
      ...(version ? [`/opt/homebrew/bin/python${version}`, `/usr/local/bin/python${version}`, `/usr/bin/python${version}`, `python${version}`] : []),
      "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3", "python3",
    ];
    for (const c of [...new Set(candidates)]) {
      if (c.includes(sep) && !existsSync(c)) continue;
      if ((await this.magic(c)) === magicHex) return c;
    }
    return undefined;
  }
}

/** Check many .pyc files: header against source, then code objects where Python would run the file. */
export async function checkPycFiles(pycs: string[], o: PycCheckOptions = {}): Promise<PycCheck[]> {
  const run = o.runner ?? defaultRunner;
  const explicit = [...(o.pythons ?? []), ...(process.env.INGRESS_PYTHON ? [process.env.INGRESS_PYTHON] : [])];
  const pool = new InterpreterPool(run, explicit);
  const results: PycCheck[] = [];
  /** timestamp .pyc files whose headers match, to be compared by interpreter */
  const toCompare = new Map<string, Array<{ i: number; pyc: string; py: string; opt: number }>>();
  const noInterpreter: number[] = [];

  for (const pyc of pycs) {
    const loc = sourceForPyc(pyc);
    let bytes: Uint8Array;
    try { bytes = readFileSync(pyc); } catch { results.push({ pyc, layout: loc.layout, optimize: loc.optimize, status: "not-pyc", severity: "info", how: "could not be read" }); continue; }
    const header = parsePycHeader(bytes);
    if (!header) { results.push({ pyc, layout: loc.layout, optimize: loc.optimize, status: "not-pyc", severity: "review", how: "named .pyc but has no Python bytecode header" }); continue; }
    const base = { pyc, layout: loc.layout, header, optimize: loc.optimize };
    let srcStat;
    try { srcStat = statSync(loc.source); } catch { srcStat = undefined; }
    if (!srcStat || !srcStat.isFile()) {
      results.push(loc.layout === "cache"
        ? { ...base, status: "orphan-cache", severity: "info", how: "no .py beside its __pycache__: left over, and Python does not import it" }
        : { ...base, status: "orphan-sourceless", severity: "review", how: "no .py beside it: Python imports this .pyc, and its code cannot be read as source" });
      continue;
    }
    const withSource = { ...base, source: loc.source };
    if (header.mode !== "timestamp") {
      let src: Uint8Array;
      try { src = readFileSync(loc.source); } catch { results.push({ ...withSource, status: "header-match", severity: "info", how: "the source could not be read" }); continue; }
      const h = pycSourceHash(bytes.subarray(0, 4), src, header.version);
      if (h === header.sourceHash) results.push({ ...withSource, status: "match", severity: "ok", how: `source hash matches (${header.mode})` });
      else if (header.mode === "hash-unchecked") results.push({ ...withSource, status: "mismatch", severity: "high", how: `source hash ${h} differs from the header's ${header.sourceHash}, and the header tells Python not to check it: this .pyc runs, and it is not compiled from this .py` });
      else results.push({ ...withSource, status: "hash-mismatch", severity: "review", how: `source hash ${h} differs from the header's ${header.sourceHash}: Python recompiles instead of running it, but the file is not from this source` });
      continue;
    }
    const mtime = Math.floor(srcStat.mtimeMs / 1000) % 2 ** 32, size = srcStat.size % 2 ** 32;
    if (header.mtime !== mtime || header.size !== size) {
      results.push({ ...withSource, status: "stale", severity: "info", how: `header (mtime ${header.mtime}, ${header.size} bytes) does not match the source (mtime ${mtime}, ${size} bytes): Python recompiles and does not run this file` });
      continue;
    }
    const i = results.length;
    results.push({ ...withSource, status: "header-match", severity: "info", how: "timestamp and size match the source (Python will run this file); code not compared" });
    if (o.compile === false) continue;
    const py = await pool.find(header.magicHex, header.version, pyc);
    if (!py) { noInterpreter.push(i); continue; }
    const list = toCompare.get(py) ?? [];
    list.push({ i, pyc, py: loc.source, opt: loc.optimize });
    toCompare.set(py, list);
  }
  for (const i of noInterpreter) results[i].how = `timestamp and size match the source (Python will run this file); code could not be compared: no Python ${results[i].header?.version ?? "of that version"} with magic ${results[i].header?.magicHex} here`;

  for (const [py, items] of toCompare) {
    const answers = new Map<number, string>();
    const runBatch = async (batch: typeof items) => {
      const r = await run(py, ["-I", "-c", COMPARE_SCRIPT], batch.map((x) => JSON.stringify(x)).join("\n") + "\n", Math.max(30_000, batch.length * 2_000));
      for (const line of r.stdout.split("\n")) { try { const j = JSON.parse(line); answers.set(j.i, j.r); } catch { /* partial line */ } }
    };
    for (let k = 0; k < items.length; k += 500) await runBatch(items.slice(k, k + 500));
    // a crash stops the batch: the rest are tried one by one, and the one that crashes is reported as such
    const missing = items.filter((x) => !answers.has(x.i));
    for (const x of missing) await runBatch([x]);
    for (const x of items) {
      const r = answers.get(x.i);
      const res = results[x.i];
      if (r === "same") { res.status = "match"; res.severity = "ok"; res.how = `timestamp matches and the code objects equal a fresh compile with ${basename(py)}`; }
      else if (r === "different") { res.status = "mismatch"; res.severity = "high"; res.how = `timestamp and size match, so Python runs this file, but its code differs from a fresh compile of the .py with ${basename(py)}: it was rewritten after compiling`; }
      else res.how = `timestamp and size match (Python will run this file); code could not be compared (${r ?? "the interpreter stopped while reading it"})`;
    }
  }
  return results;
}

// ---------------------------------------------------------------- folders

const SKIP_DIRS = new Set([".git", ".hg", ".svn", "node_modules"]);

/** every .pyc and .pyo, and optionally every .py, under a folder (symbolic links are not followed) */
export function listPythonFiles(root: string, max = 200_000): { pyc: string[]; py: string[]; truncated: boolean } {
  const pyc: string[] = [], py: string[] = [];
  let truncated = false;
  const go = (dir: string, depth: number) => {
    if (depth > 40) return;
    let names: string[];
    try { names = readdirSync(dir).sort(); } catch { return; }
    for (const n of names) {
      if (pyc.length + py.length >= max) { truncated = true; return; }
      const abs = join(dir, n);
      let st;
      try { st = lstatSync(abs); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) { if (!SKIP_DIRS.has(n)) go(abs, depth + 1); continue; }
      if (!st.isFile()) continue;
      if (/\.py[co]$/i.test(n)) pyc.push(abs);
      else if (/\.pyw?$/i.test(n)) py.push(abs);
    }
  };
  let st;
  try { st = lstatSync(root); } catch { return { pyc, py, truncated }; }
  if (st.isFile()) { (/\.py[co]$/i.test(root) ? pyc : py).push(root); return { pyc, py, truncated }; }
  go(root, 0);
  return { pyc, py, truncated };
}

export interface PyCheckReport {
  root: string;
  startedAt: string;
  pyc: PycCheck[];
  source: Array<{ file: string; findings: PyFinding[] }>;
  sourceFilesRead: number;
  summary: { pyc: number; match: number; headerMatch: number; stale: number; mismatch: number; hashMismatch: number; orphanCache: number; orphanSourceless: number; notPyc: number; sourceHigh: number; sourceReview: number };
  notes: string[];
}

/** `ingress pycheck`: every .pyc under a folder checked against its .py, and (with source) every .py read by the rules */
export async function pycheck(root: string, o: PycCheckOptions & { source?: boolean; maxFiles?: number } = {}): Promise<PyCheckReport> {
  const startedAt = new Date().toISOString();
  const { pyc, py, truncated } = listPythonFiles(root, o.maxFiles);
  const checks = await checkPycFiles(pyc, o);
  const source: PyCheckReport["source"] = [];
  let read = 0;
  if (o.source) for (const f of py) {
    let t: string;
    try { if (statSync(f).size > 4_000_000) continue; t = readFileSync(f, "utf8"); } catch { continue; }
    read++;
    const findings = scanPythonSource(t, f).filter(isPythonAlarm);
    if (findings.length) source.push({ file: f, findings });
  }
  const count = (s: PycStatus) => checks.filter((c) => c.status === s).length;
  const notes: string[] = [];
  if (truncated) notes.push(`stopped after ${o.maxFiles ?? 200_000} files`);
  const uncompared = checks.filter((c) => c.status === "header-match").length;
  if (uncompared) notes.push(`${uncompared} .pyc file(s) that Python would run could not be compared with their source: unknown, not clean`);
  return {
    root, startedAt, pyc: checks.map((c) => ({ ...c, pyc: relative(root, c.pyc) || c.pyc, source: c.source && (relative(root, c.source) || c.source) })),
    source: source.map((s) => ({ ...s, file: relative(root, s.file) || s.file })), sourceFilesRead: read,
    summary: {
      pyc: checks.length, match: count("match"), headerMatch: count("header-match"), stale: count("stale"), mismatch: count("mismatch"), hashMismatch: count("hash-mismatch"),
      orphanCache: count("orphan-cache"), orphanSourceless: count("orphan-sourceless"), notPyc: count("not-pyc"),
      sourceHigh: source.reduce((n, s) => n + s.findings.filter((f) => f.severity === "high").length, 0),
      sourceReview: source.reduce((n, s) => n + s.findings.filter((f) => f.severity === "review").length, 0),
    },
    notes,
  };
}

export function formatPycheck(r: PyCheckReport): string {
  const s = r.summary;
  const lines = [
    `pycheck ${r.root}`,
    `  .pyc files: ${s.pyc}  verified ${s.match}  runs but not compared ${s.headerMatch}  stale ${s.stale}  MISMATCH ${s.mismatch}  hash mismatch ${s.hashMismatch}  sourceless ${s.orphanSourceless}  left over ${s.orphanCache}${s.notPyc ? `  not bytecode ${s.notPyc}` : ""}`,
  ];
  for (const c of r.pyc.filter((c) => c.severity === "high" || c.severity === "review")) lines.push(`  [${c.severity}] ${c.pyc}: ${c.how}`);
  if (r.sourceFilesRead) {
    lines.push(`  .py files read: ${r.sourceFilesRead}  high ${s.sourceHigh}  review ${s.sourceReview}`);
    for (const f of r.source) for (const x of f.findings) lines.push(`  [${x.severity}] ${f.file}:${x.line} ${x.title}\n      ${x.evidence}`);
  }
  for (const n of r.notes) lines.push(`  note: ${n}`);
  return lines.join("\n");
}
