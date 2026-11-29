/**
 * The CPU-heavy passes that run after the visible/hidden segments are final: supply chain, code behaviour, meaning,
 * the learned classifier and the secrets scan. Each is a pure function of its input (the segments, the raw body,
 * the decoded payloads, the kind and the page's host), so they can run on this thread or on a worker thread and
 * give byte-identical findings. The engine pushes the results into its findings in the same order as before.
 */
import type { Finding, TextSegment } from "./types.js";
import { scanSupplyChain } from "./supplychain.js";
import { scanCode } from "./codepass.js";
import { scanMeaning } from "./meaning.js";
import { scanClassifier } from "./classifier.js";
import { scanSecrets } from "./secrets.js";

export interface PostInput {
  kind: string;
  raw: string;
  segments: TextSegment[];
  decodedPayloads: string[];
  /** the page's host, undefined for inline content */
  pageHost?: string;
  classifier: boolean;
}

export interface PostOutput {
  supplychain: Finding[];
  code: ReturnType<typeof scanCode>;
  meaning: Finding[];
  classifier?: Finding[];
  secrets: Finding[];
  t: { supplychain: number; code: number; meaning: number; classifier?: number; secrets: number };
}

export function runPostPasses(i: PostInput): PostOutput {
  const t: PostOutput["t"] = { supplychain: 0, code: 0, meaning: 0, secrets: 0 };
  let s = performance.now();
  // the passes take the kind as the engine's ContentKind; it is passed through unchanged
  const kind = i.kind as Parameters<typeof scanSupplyChain>[0]["kind"];
  const supplychain = scanSupplyChain({ kind, raw: i.raw, segments: i.segments, decodedPayloads: i.decodedPayloads, pageHost: i.pageHost });
  t.supplychain = performance.now() - s; s = performance.now();
  const code = scanCode({ kind: i.kind, raw: i.raw, segments: i.segments, decodedPayloads: i.decodedPayloads });
  t.code = performance.now() - s; s = performance.now();
  const meaning = scanMeaning({ kind, segments: i.segments, decodedPayloads: i.decodedPayloads, pageHost: i.pageHost });
  t.meaning = performance.now() - s;
  let classifier: Finding[] | undefined;
  if (i.classifier) {
    s = performance.now();
    // what the model was trained on is a message's subject and body: its address lines (From, To, Date) are
    // not prose, and a line of addresses is not evidence of anything
    const deliveredText = i.segments.filter((x) => (x.visibility === "visible" || (x.visibility === "attribute" && x.path.endsWith("@alt"))) && !/\/header:(from|to|cc|reply-to|date)$|\/sender$|\/speaker$/.test(x.path)).map((x) => x.text).join("\n");
    classifier = scanClassifier({ visible: deliveredText, segments: i.segments, kind });
    t.classifier = performance.now() - s;
  }
  s = performance.now();
  const secrets = scanSecrets(i.segments, i.decodedPayloads);
  t.secrets = performance.now() - s;
  return { supplychain, code, meaning, classifier, secrets, t };
}
