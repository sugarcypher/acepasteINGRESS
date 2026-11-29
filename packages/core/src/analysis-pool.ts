/**
 * A small pool of worker threads for the post passes (postpasses.ts). Performance only: the passes are pure, so a
 * result from a worker is the same as one computed on this thread, and any worker failure (it crashed, threw, or
 * took longer than the task timeout) falls back to computing the same passes here.
 *
 * Why: the meaning and classifier passes are synchronous and can take seconds on a large page. On the main thread
 * they block the event loop, which (1) serialises concurrent scans in one process (HTTP service, corpusscan, folder
 * filescan, reposcan) onto one core and stalls every other client of the HTTP service, and (2) prevents a headless
 * render from running at the same time as them. Workers are created on first use, kept warm, do not keep the
 * process alive when idle, and number min(cores, 4) by default (INGRESS_WORKERS=N; 0 turns the pool off).
 */
import { Worker } from "node:worker_threads";
import { availableParallelism } from "node:os";
import { runPostPasses, type PostInput, type PostOutput } from "./postpasses.js";

interface Task { id: number; msg: { id: number; input?: PostInput; test?: string }; resolve: (o: PostOutput) => void; reject: (e: Error) => void; timer?: ReturnType<typeof setTimeout>; cost: number; queuedAt: number }
interface Slot { w: Worker; busy?: Task }

const envInt = (k: string, d: number) => { const v = Number(process.env[k]); return process.env[k] !== undefined && Number.isFinite(v) && v >= 0 ? v : d; };
export const poolSize = () => envInt("INGRESS_WORKERS", Math.min(4, Math.max(1, availableParallelism())));
/** a task running longer than this is abandoned to the fallback and its worker replaced (0 = no limit) */
const taskTimeoutMs = () => envInt("INGRESS_WORKER_TIMEOUT_MS", 120_000);

const slots: Slot[] = [];
const queue: Task[] = [];
let nextId = 1;
export const workerPoolStats = { spawned: 0, crashed: 0, timedOut: 0, fallbacks: 0, tasks: 0 };

export function workersEnabled(): boolean { return poolSize() > 0; }

function spawn(): Slot {
  const w = new Worker(new URL("./analysis-worker.js", import.meta.url));
  workerPoolStats.spawned++;
  const slot: Slot = { w };
  w.on("message", (m: { id: number; ok: boolean; out?: PostOutput; error?: string }) => {
    const t = slot.busy;
    if (!t || t.id !== m.id) return;
    finish(slot);
    if (t.timer) clearTimeout(t.timer);
    if (m.ok) t.resolve(m.out!); else t.reject(new Error(m.error ?? "worker task failed"));
    pump();
  });
  const dead = (why: string) => {
    const i = slots.indexOf(slot);
    if (i >= 0) slots.splice(i, 1);
    const t = slot.busy;
    slot.busy = undefined;
    if (t) { if (t.timer) clearTimeout(t.timer); workerPoolStats.crashed++; t.reject(new Error(why)); }
    pump();
  };
  w.on("error", (e) => dead(`worker error: ${e.message}`));
  w.on("exit", (code) => dead(`worker exited (${code})`));
  // after the listeners: adding a 'message' listener refs the worker's port again, so an idle worker unref'd before
  // that kept the process alive (Node 22)
  w.unref();
  slots.push(slot);
  return slot;
}

function finish(slot: Slot) { slot.busy = undefined; slot.w.unref(); }

function pump() {
  while (queue.length) {
    let slot = slots.find((s) => !s.busy);
    if (!slot && slots.length < poolSize()) slot = spawn();
    if (!slot) return;
    const t = queue.splice(pickNext(), 1)[0];
    slot.busy = t;
    slot.w.ref(); // a task in flight keeps the process alive until it answers
    const limit = taskTimeoutMs();
    if (limit > 0) {
      const s = slot;
      t.timer = setTimeout(() => {
        if (s.busy !== t) return;
        workerPoolStats.timedOut++;
        s.busy = undefined;
        const i = slots.indexOf(s);
        if (i >= 0) slots.splice(i, 1);
        void s.w.terminate();
        t.reject(new Error(`worker task exceeded ${limit} ms`));
        pump();
      }, limit);
    }
    try {
      slot.w.postMessage(t.msg);
    } catch (e) {
      // the input could not be copied to the worker (e.g. a value structured clone refuses): free the slot so it does
      // not stay busy and keep the process alive, and let the caller fall back to computing the passes here
      if (t.timer) clearTimeout(t.timer);
      finish(slot);
      t.reject(e instanceof Error ? e : new Error(String(e)));
    }
  }
}

/**
 * Which queued task goes next: the smallest input first, so a short page is not held behind a long one when scans
 * overlap (the order of work only; each result is the same whatever runs first). A task that has waited more than
 * INGRESS_WORKER_MAX_WAIT_MS (1 s) goes first, oldest first, so a large input is never starved.
 */
function pickNext(): number {
  const now = performance.now(), maxWait = envInt("INGRESS_WORKER_MAX_WAIT_MS", 1000);
  let best = 0;
  for (let i = 0; i < queue.length; i++) {
    const a = queue[i], b = queue[best];
    const aOld = now - a.queuedAt > maxWait, bOld = now - b.queuedAt > maxWait;
    if (aOld !== bOld ? aOld : aOld ? a.queuedAt < b.queuedAt : a.cost < b.cost) best = i;
  }
  return best;
}

const costOf = (input?: PostInput) => (input ? input.raw.length + input.segments.reduce((n, s) => n + s.text.length, 0) : 0);

function submit(msg: Omit<Task["msg"], "id">): Promise<PostOutput> {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    workerPoolStats.tasks++;
    queue.push({ id, msg: { ...msg, id }, resolve, reject, cost: costOf(msg.input), queuedAt: performance.now() });
    pump();
  });
}

/**
 * The post passes on a worker. Rejection never reaches the caller: on any failure the same passes run here.
 * (The input is copied when it is posted, so later changes to the caller's arrays do not reach the worker.)
 */
export function runPostPassesOffThread(input: PostInput): Promise<PostOutput> {
  if (!workersEnabled()) return Promise.resolve().then(() => runPostPasses(input));
  let p: Promise<PostOutput>;
  try { p = submit({ input }); } catch { workerPoolStats.fallbacks++; return Promise.resolve().then(() => runPostPasses(input)); }
  return p.catch(() => { workerPoolStats.fallbacks++; return runPostPasses(input); });
}

/** start the workers ahead of the first task (their start-up then overlaps the parsing on this thread) */
export function prewarmWorkers(): void {
  if (!workersEnabled()) return;
  while (slots.length < poolSize()) spawn();
}

/** tests: send a failure-injection message through the pool */
export function _testTask(test: "crash" | "hang" | "throw", input: PostInput): Promise<PostOutput> {
  return submit({ input, test }).catch(() => { workerPoolStats.fallbacks++; return runPostPasses(input); });
}

/** stop every worker now (tests, a service shutting down) */
export async function closeWorkerPool(): Promise<void> {
  const all = slots.splice(0);
  await Promise.all(all.map((s) => s.w.terminate()));
}

export function workerThreadIds(): number[] { return slots.map((s) => s.w.threadId); }
