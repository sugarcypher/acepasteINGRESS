/** Worker thread for the post passes (postpasses.ts). One task at a time; answers { id, ok, out | error }. */
import { parentPort } from "node:worker_threads";
import { runPostPasses, type PostInput } from "./postpasses.js";

parentPort?.on("message", (m: { id: number; input?: PostInput; test?: "crash" | "hang" | "throw" }) => {
  if (m.test === "crash") process.exit(3);
  if (m.test === "hang") { for (;;) { /* test only: a task that never returns */ } }
  try {
    if (m.test === "throw") throw new Error("test failure");
    parentPort!.postMessage({ id: m.id, ok: true, out: runPostPasses(m.input!) });
  } catch (e) {
    parentPort!.postMessage({ id: m.id, ok: false, error: String((e as Error)?.message ?? e) });
  }
});
