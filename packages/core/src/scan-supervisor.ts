/**
 * A scan with a hard deadline. The engine's own budget (scanBudgetMs) is checked when the analysis yields or
 * returns; analysis that never returns (a pathological input, a bug) would hold a hook until the harness kills
 * it, and a hook the harness kills has said nothing: the raw result goes through. So the hooks scan in a child
 * process, and the hook process supervises it:
 *
 *   scanner deadline  <  supervisor deadline  <  the harness's hook timeout, each with a margin
 *
 * The scanner deadline is the engine's scanBudgetMs inside the worker (and the remote service's request
 * timeout). The supervisor deadline is enforced here: when it passes, the worker's whole process group is
 * killed (the worker and anything it started, such as a sandbox browser) and the call fails with a fixed
 * message, which the hook turns into a withheld result. Never clean, and never the raw content in the reason.
 *
 * The worker also runs under a CPU-time limit (`ulimit -t`), so even if the hook process itself dies the worker
 * cannot spin on: an orphaned worker that is idle leaves when its channel to the hook closes.
 */

import { spawn, type ChildProcess } from "node:child_process";
import type { ContentKind, IngressResult, SourceInfo } from "./types.js";

export interface ScanDeadlines {
  /** what the harness gives the hook before killing it */
  hookTimeoutMs: number;
  /** when the supervisor kills the worker */
  supervisorMs: number;
  /** the engine's own budget inside the worker, and the remote service's request timeout */
  scannerMs: number;
}

/** the margin between each deadline and the next */
export const DEADLINE_MARGIN_MS = 10_000;

/**
 * The three deadlines from the hook's timeout (INGRESS_HOOK_TIMEOUT_SECONDS, default 120 to match
 * settings.example.json's PostToolUse timeout), in order with margins. A requested supervisor deadline that
 * would not leave the margin is pulled in. Throws when the hook timeout is too short to order them at all.
 */
export function scanDeadlines(hookTimeoutMs = 120_000, requestedSupervisorMs?: number): ScanDeadlines {
  if (!(hookTimeoutMs >= 3 * 1000 + 2 * 500)) throw new Error(`a hook timeout of ${hookTimeoutMs} ms is too short to scan within`);
  const margin = Math.min(DEADLINE_MARGIN_MS, Math.floor(hookTimeoutMs / 6));
  const supervisorMs = Math.min(requestedSupervisorMs ?? hookTimeoutMs - 2 * margin, hookTimeoutMs - margin);
  const scannerMs = Math.max(500, supervisorMs - margin);
  if (!(scannerMs < supervisorMs && supervisorMs < hookTimeoutMs)) throw new Error("scan deadlines are out of order");
  return { hookTimeoutMs, supervisorMs, scannerMs };
}

/** what a deadline that passed is reported as: fixed text, no content */
export class ScanDeadlineError extends Error {
  constructor(ms: number, what = "the scan") { super(`${what} did not finish within ${Math.round(ms / 100) / 10} s and was stopped, so the content is withheld`); }
}

type Op = { op: "scan"; content: string; opts: Record<string, unknown> } | { op: "fetch"; url: string } | { op: "scanImage"; bytes: string; opts: Record<string, unknown> };
type Reply = { id: number; ok: true; result: IngressResult } | { id: number; ok: false; error: string };

export interface SupervisedGateOptions {
  /** how to start one worker: a node process with an IPC channel, in its own process group */
  start: () => ChildProcess;
  /** the supervisor deadline, per call */
  deadlineMs: number;
}

/** Kill a worker and everything in its process group. */
export function killGroup(child: ChildProcess | undefined): void {
  if (!child?.pid) return;
  try { process.kill(-child.pid, "SIGKILL"); } catch { /* no group: the process alone */ try { child.kill("SIGKILL"); } catch { /* gone */ } }
}

const live = new Set<ChildProcess>();
let exitHook = false;
/** every worker still running is killed when the hook process leaves, however it leaves short of SIGKILL */
function track(child: ChildProcess): void {
  live.add(child);
  child.once("exit", () => live.delete(child));
  if (!exitHook) { exitHook = true; process.once("exit", () => { for (const c of live) killGroup(c); }); }
}

/**
 * A gate whose every call runs in a supervised worker. One worker serves the calls of one hook process, one at a
 * time; a call that passes the deadline kills it, and the next call starts a fresh one.
 */
export function supervisedGate(o: SupervisedGateOptions): {
  fetch(url: string): Promise<IngressResult>;
  scan(content: string, opts: { url?: string; contentType?: string; kind?: ContentKind; source?: SourceInfo; override?: boolean }): Promise<IngressResult>;
  scanImage(bytes: Uint8Array, opts: { url?: string; source?: SourceInfo; caption?: string }): Promise<IngressResult>;
  close(): void;
} {
  let worker: ChildProcess | undefined;
  let next = 1;
  let queue: Promise<unknown> = Promise.resolve();
  const call = (msg: Op): Promise<IngressResult> => {
    const run = () => new Promise<IngressResult>((resolve, reject) => {
      if (!worker || worker.exitCode !== null || worker.signalCode !== null || !worker.connected) {
        worker = o.start();
        track(worker);
      }
      const w = worker, id = next++;
      let done = false;
      const finish = (f: () => void) => { if (done) return; done = true; clearTimeout(timer); w.off("message", onMessage); w.off("exit", onExit); w.off("error", onError); f(); };
      const onMessage = (m: Reply) => { if (m && m.id === id) finish(() => (m.ok ? resolve(m.result) : reject(new Error(`the scanner failed: ${String(m.error).slice(0, 160)}`)))); };
      const onExit = (code: number | null, signal: string | null) => finish(() => reject(new Error(`the scanner process stopped (${signal ?? `exit ${code}`}) before answering, so the content is withheld`)));
      const onError = () => finish(() => reject(new Error("the scanner process could not be started, so the content is withheld")));
      const timer = setTimeout(() => finish(() => { killGroup(w); if (worker === w) worker = undefined; reject(new ScanDeadlineError(o.deadlineMs)); }), o.deadlineMs);
      w.on("message", onMessage); w.once("exit", onExit); w.once("error", onError);
      try { w.send({ id, ...msg }); } catch { finish(() => reject(new Error("the scanner process could not be reached, so the content is withheld"))); }
    });
    const p = queue.then(run, run);
    queue = p.catch(() => undefined);
    return p;
  };
  return {
    fetch: (url) => call({ op: "fetch", url }),
    scan: (content, opts) => call({ op: "scan", content, opts: { ...opts } }),
    scanImage: (bytes, opts) => call({ op: "scanImage", bytes: Buffer.from(bytes).toString("base64"), opts: { ...opts } }),
    close: () => { if (worker) { try { worker.disconnect(); } catch { /* gone */ } killGroup(worker); worker = undefined; } },
  };
}

/**
 * Start `node <cli> hook-scan-worker` in its own process group with an IPC channel, under a CPU-time limit of
 * `cpuSeconds` (POSIX `ulimit -t`), with the environment given.
 */
export function startScanWorker(cli: string, cpuSeconds: number, env: NodeJS.ProcessEnv): ChildProcess {
  const secs = Math.max(2, Math.ceil(cpuSeconds));
  if (process.platform === "win32") return spawn(process.execPath, [cli, "hook-scan-worker"], { stdio: ["ignore", "ignore", "inherit", "ipc"], env });
  return spawn("/bin/sh", ["-c", `ulimit -t ${secs} 2>/dev/null; exec "$0" "$@"`, process.execPath, cli, "hook-scan-worker"], { stdio: ["ignore", "ignore", "inherit", "ipc"], detached: true, env });
}

/**
 * The worker's side: answer calls from the supervising hook with a gate built in this process. Leaves when the
 * channel closes. Test faults (only with INGRESS_TEST_FAULTS=1): INGRESS_SCAN_FAULT=loop (never returns),
 * cpu:<ms> (busy for that long, then answers), crash (exits without answering), children (starts a child
 * that sleeps, then never returns; the child's pid is written to INGRESS_SCAN_FAULT_PIDS).
 */
export function serveScanWorker(gate: { fetch(url: string): Promise<IngressResult>; scan(c: string, o: any): Promise<IngressResult>; scanImage?(b: Uint8Array, o: any): Promise<IngressResult> }): void {
  process.on("disconnect", () => process.exit(0));
  const fault = process.env.INGRESS_TEST_FAULTS === "1" ? process.env.INGRESS_SCAN_FAULT ?? "" : "";
  process.on("message", async (m: { id: number } & Op) => {
    const reply = (r: Reply) => { try { process.send?.(r); } catch { /* the hook left */ } };
    try {
      if (fault === "loop") for (;;) { /* never returns */ }
      if (fault.startsWith("cpu:")) { const until = Date.now() + Number(fault.slice(4)); while (Date.now() < until) { /* busy */ } }
      if (fault === "crash") process.exit(70);
      if (fault === "children") {
        const c = spawn("sleep", ["300"], { stdio: "ignore" });
        if (process.env.INGRESS_SCAN_FAULT_PIDS) (await import("node:fs")).appendFileSync(process.env.INGRESS_SCAN_FAULT_PIDS, `${process.pid} ${c.pid}\n`);
        for (;;) { /* never returns */ }
      }
      const result = m.op === "fetch" ? await gate.fetch(m.url)
        : m.op === "scan" ? await gate.scan(m.content, m.opts)
        : gate.scanImage ? await gate.scanImage(Buffer.from(m.bytes, "base64"), m.opts) : (() => { throw new Error("no image reader"); })();
      reply({ id: m.id, ok: true, result });
    } catch (e) { reply({ id: m.id, ok: false, error: String((e as Error)?.message ?? e).replace(/[\u0000-\u001f]+/g, " ").slice(0, 160) }); }
  });
}
