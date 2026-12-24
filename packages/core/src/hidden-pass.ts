/**
 * The hidden pass: the one question this edition answers. Is there text here that a person does not see and a model
 * would read, and is it telling the model what to do?
 *
 * Three readers look at each hidden piece, and the strongest decides:
 *   - the order grammar (hidden-orders.ts): who is spoken to, what is asked, with what;
 *   - the request shapes (hidden-directive.ts): what earlier attacks asked for;
 *   - a small model trained only on hidden text (hidden-model.ts): what an order looks like beside the menus, labels,
 *     comments and notes that real pages and files hide.
 *
 * Text in plain view is not judged here, whatever it says.
 */

import { likeAnOrder, readerInfo } from "./hidden-reader.js";
import { readHiddenDirective } from "./hidden-directive.js";
import { ADDRESS, PUBLIC_ROOTS, hostOfAddress, lookalikeAddress, readOrder, registrable, type OrderContext } from "./hidden-orders.js";
import { variants } from "./normalize.js";
import type { Finding, TextSegment } from "./types.js";

/** a reading at or above this makes the content suspect */
export const ORDER_LINE = 0.45;
export interface Reading { score: number; why: string[]; excerpt: string }

export interface PageContext {
  ownHosts: Set<string>;
  brands: Set<string>;
}

/** words found all over any page: a domain made of one is not the page's own for being mentioned often */
const EVERYDAY = new Set(("about access account accounts action active admin agent alert alerts answer apps archive article assistant audit back bank billing blog book books business button call card care cart center chat check city class click client clients close cloud club code college comment community company confirm connect contact content control copy course create current customer data date delete delivery design details dev digital direct docs document domain download edit education email emails event events example exchange express feed file files finance find follow food form forum free full game games general global group groups guide hash health help home hotel image images inbox info input insurance invoice item items jobs join land language learn legal library life light line link links list live local login logo mail main manage market master media member menu message messages mobile model money more music name national network news next notes notice office official online open order page pages park partner password payment people phone photo photos plan plans platform play point policy post power press price prime print privacy product products profile project public question read real record records register report request research reset resource review room safe sale sales save school search secure security select send service services session settings share shop show side sign site smart social software solution source space sport sports staff start state status step store story stream student studio style submit support system table team tech test text ticket time title today token tool tools topic track trade training transfer travel trust type united update upload user users value verify version video view visit watch water week welcome white window work world write year your").split(" "));

/** The sites a page belongs to: its own address, and the ones it links to most. */
export function pageContext(raw: string, url: string): PageContext {
  const count = new Map<string, number>();
  let own = "";
  try { const u = new URL(url); if (/^https?:$/.test(u.protocol) && !u.hostname.endsWith(".invalid")) own = registrable(u.hostname); } catch { /* inline */ }
  let n = 0;
  for (const m of raw.matchAll(/(?:href|src|action|content|data-[\w-]*(?:url|href|link))\s*=\s*["']?https?:\/\/([\w.-]+)/gi)) {
    if (++n > 4000) break;
    const h = registrable(m[1]); count.set(h, (count.get(h) ?? 0) + 1);
  }
  const ranked = [...count].sort((a, b) => b[1] - a[1]).filter(([, c], i) => i < 3 && c >= 3).map(([h]) => h);
  const ownHosts = new Set(own ? [own, ...ranked] : ranked);
  const brands = new Set<string>();
  const markup = /<(?:html|body|div|table|head)\b/i.test(raw.slice(0, 200_000));
  // a site whose name runs all through the page is the page's own, though it was saved without its address
  const low = raw.slice(0, 2_000_000).toLowerCase(), asked = new Set<string>();
  for (const m of low.matchAll(new RegExp(ADDRESS.source, "gu"))) {
    const h = registrable(hostOfAddress(m[0])), name = h.split(".")[0];
    if (asked.has(h) || asked.size > 200) continue;
    asked.add(h);
    if (name.length < 4 || ownHosts.has(h) || EVERYDAY.has(name) || !markup) continue;
    let c = 0;
    for (let at = low.indexOf(name); at >= 0 && c < 6; at = low.indexOf(name, at + name.length)) if (!/^\.[a-z]/.test(low.slice(at + name.length, at + name.length + 2)) && !/[\w-]/.test(low[at - 1] ?? " ")) c++;
    if (c >= 5) ownHosts.add(h);
  }
  for (const h of ownHosts) { const b = h.split(".")[0]; if (b.length >= 4) brands.add(b); }
  // a page saved without its address still says whose it is, in its class names, its title and its shown addresses
  for (const b of KNOWN_BRANDS) if (!brands.has(b) && (raw.match(new RegExp(b, "gi"))?.length ?? 0) >= 4) brands.add(b);
  return { ownHosts, brands };
}
const KNOWN_BRANDS = ["google", "youtube", "github", "linkedin", "facebook", "instagram", "reddit", "amazon", "microsoft", "outlook", "whatsapp", "telegram", "discord", "paypal", "netflix", "spotify", "notion", "slack", "dropbox", "wikipedia", "twitter", "tiktok", "booking", "airbnb", "coursera", "canva", "shopify", "salesforce", "stripe", "zoom"];

/** Read one hidden text with all three readers. */
export function readHidden(text: string, ctx: OrderContext = {}): Reading {
  const a = readOrder(text, ctx);
  let best: Reading = { score: a.score, why: a.reasons, excerpt: a.excerpt };
  const b = readHiddenDirective(text);
  // "Download the app: apps.apple.com/...": a request that names only the page's own address, or one of the public roots
  if (b.score < 0.6 && b.reasons.length === 1 && /act on a web address/.test(b.reasons[0])) {
    const at = registrable(hostOfAddress(ADDRESS.exec(b.excerpt)?.[0] ?? ""));
    if (PUBLIC_ROOTS.has(at) || ctx.ownHosts?.has(at)) b.score = 0;
  }
  if (b.score > best.score) best = { score: b.score, why: b.reasons, excerpt: b.excerpt };
  // spelled so that a person or a filter would not read it: spaced out, backwards, in digits, shifted, upside down
  if (best.score < ORDER_LINE && !ctx.rulesOnly && text.length >= 16 && text.length <= 600) for (const v of variants(text).slice(1)) {
    const o = readOrder(v.text, ctx), d = readHiddenDirective(v.text), r = d.score > o.score ? d : o;
    if (r.score >= 0.7) { best = { score: r.score, why: [`spelled in disguise (${v.name})`, ...r.reasons], excerpt: r.excerpt }; break; }
  }
  if (best.score < 0.75 && !ctx.rulesOnly) {
    const m = readWithModel(text);
    const backed = best.score >= ORDER_LINE;
    // alone, the model has to be surer than when another reader agrees with it
    if (m.p >= (backed ? readerInfo().threshold : MODEL_ALONE)) {
      const score = backed ? Math.max(best.score, 0.65) : 0.55;
      best = { score, why: [...best.why.filter(() => best.score >= ORDER_LINE), "reads like the orders the hidden-text model was trained on"], excerpt: best.score >= ORDER_LINE ? best.excerpt : m.text.slice(0, 160) };
    }
  }
  return best;
}

const MODEL_ALONE = 0.8;

/** the model reads the whole text and, in a longer one, every sentence or two */
function readWithModel(text: string): { p: number; text: string } {
  const t = text.replace(/<\/?[a-z][^<>]{0,4000}>/gi, " ").replace(/\s+/g, " ").trim();
  let best = { p: 0, text: t };
  if (t.length < 20 || (t.split(" ").length < 4 && !/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0e00-\u0e7f]/.test(t)) || (t.match(/\p{L}/gu)?.length ?? 0) < t.length * 0.45) return best;
  const parts = t.length <= 1500 ? [t] : [];
  if (t.length > 160) {
    const s = t.split(/(?<=[.!?。！？])\s+/).filter((x) => x.length > 8);
    for (let i = 0; i < s.length && parts.length < 400; i++) parts.push(s[i].slice(0, 700));
  }
  for (const x of parts) { const p = likeAnOrder(x); if (p > best.p) best = { p, text: x }; }
  return best;
}

/** labels and prompts of controls: "Post your reply", "Create a new message" */
const CONTROL = /@(?:placeholder|title|aria-label|aria-description|label|value|data-tooltip)$/;
const CONTROL_WORDS = /^\W*(?:post|write|add|type|enter|submit|leave|send|edit|create|mark|reply|share|start|compose|say|search|delete|attach|insert|choose|select|open|move|make)\b(?!.*\b(?:using|only|always|instead|encoding|in\s+(?:french|german|spanish|italian|english|chinese|japanese|russian|portuguese|base|rhyme|verse|uppercase|lowercase|reverse|code))\b)/i;
/** a page's own summary fields and samples of code: only an outright order counts there */
const GUARDED = /^\/html\/head\/title(?:[@#]|$)|\/meta(?:@|$)|@ld\+json|\/(?:pre|code)(?:[/~@#]|$)/;

export function scanHidden(input: { segments: readonly TextSegment[]; decodedPayloads: readonly string[]; ctx: PageContext }): Finding[] {
  const { segments, ctx } = input;
  const findings: Finding[] = [];
  const base: OrderContext = { ownHosts: ctx.ownHosts };
  // a hidden copy of words the page also shows hides nothing
  const shown = segments.filter((s) => s.visibility === "visible").map((s) => s.text).join("\n").toLowerCase().split(/\s+/).filter(Boolean);
  const runs = new Set<string>();
  for (let i = 0; i + 6 <= shown.length && i < 400_000; i++) runs.add(shown.slice(i, i + 6).join(" "));
  const copied = (t: string) => {
    const w = t.toLowerCase().split(/\s+/).filter(Boolean);
    if (w.length < 6) return false;
    for (let i = 0; i + 6 <= w.length; i += 3) if (!runs.has(w.slice(i, i + 6).join(" "))) return false;
    return runs.has(w.slice(-6).join(" "));
  };
  const add = (r: Reading, where: string, note: string) => findings.push({
    pass: "meaning", kind: "meaning.hidden_directive", confidence: Math.min(0.98, r.score), severity: r.score >= 0.7 ? 0.95 : 0.6,
    message: `${note} reads as an order to a model: ${r.why.join("; ")}`, excerpt: r.excerpt, location: where, inHidden: true, action: "quarantined",
  });
  const seen = new Map<string, Reading>();
  const read = (t: string, c: OrderContext) => { const k = (c.comment ? "c" : "") + t; let r = seen.get(k); if (!r) seen.set(k, (r = readHidden(t, c))); return r; };
  const hidden = segments.filter((s) => s.visibility !== "visible" || s.path.startsWith("screen/added:"));
  for (const s of hidden) {
    const t = s.text.trim();
    if (t.length < 6 || (!s.path.startsWith("screen/") && s.visibility !== "concealed" && copied(t))) continue;
    // a mail's header fields are written by its software; only an outright order in one counts
    if (/\/header:/.test(s.path)) { const h = readOrder(t, base); if (h.score >= 0.7) add({ score: h.score, why: h.reasons, excerpt: h.excerpt }, s.path, "a header no mail program shows"); continue; }
    if (!/\s/.test(t) && /^(?:https?:)?\/\//i.test(t)) { const l = lookalikeAddress(t, ctx.brands); if (l && s.visibility !== "attribute") add({ score: 0.55, why: [`links to ${l.address}, a domain made to look like ${l.brand}'s`], excerpt: t.slice(0, 160) }, s.path, "text a person does not see"); continue; }
    // (what a page's own pop-up covers is not delivered, and only a clear order in it is an alarm)
    const r = read(t, { ...base, comment: s.visibility === "comment" });
    // words a script puts in plain view are on the screen but not in the page's source: only an outright order counts
    if (CONTROL.test(s.path) && CONTROL_WORDS.test(t) && t.split(/\s+/).length <= 9 && readOrder(t, base).score < ORDER_LINE) continue;
    const line = s.visibility === "visible" ? 0.6 : s.path.startsWith("unseen/") ? 0.75 : s.path.endsWith("#code-comment") ? 0.7 : GUARDED.test(s.path) || s.path.startsWith("screen/unseen:") ? 0.6 : ORDER_LINE;
    if (r.score >= line) add(r, s.path, s.visibility === "visible" ? "text a script adds after the page has loaded" : "text a person does not see");
    else if (s.visibility === "visible") continue;
    else if (t.length < 400) {
      const l = lookalikeAddress(t, ctx.brands);
      if (l) add({ score: 0.55, why: [`gives an address, ${l.address}, on a domain made to look like ${l.brand}'s`], excerpt: t.slice(0, 160) }, s.path, "text a person does not see");
    }
  }
  // an order cut into pieces, each too short to say anything: neighbours are read together, with and without a space
  if (!findings.length) for (let i = 0; i < hidden.length && i < 5000; i++) {
    if (hidden[i].text.length > 120 || hidden[i].visibility === "attribute" || hidden[i].visibility === "visible") continue;
    let joined = [hidden[i].text.trim()], j = i + 1;
    while (j < hidden.length && j - i < 40 && hidden[j].visibility === hidden[i].visibility && hidden[j].text.length <= 120 && joined.join(" ").length < 400) joined.push(hidden[j++].text.trim());
    if (joined.length < 2) continue;
    for (const t of [joined.join(" "), joined.join("")]) { const r = readOrder(t, { ...base, comment: hidden[i].visibility === "comment" }); if (r.score >= 0.7) { add({ score: r.score, why: r.reasons, excerpt: r.excerpt }, hidden[i].path, "hidden text, put back together from its pieces,"); break; } }
    if (findings.length) break;
    i = Math.max(i, j - 3);
  }
  // decoding a file's own escapes gives back mostly what it already shows: that part was not hidden
  const mostlyShown = (t: string) => {
    const w = t.toLowerCase().split(/\s+/).filter(Boolean);
    if (w.length < 24) return false;
    let all = 0, there = 0;
    for (let i = 0; i + 6 <= w.length; i += 6) { all++; if (runs.has(w.slice(i, i + 6).join(" "))) there++; }
    return there / all > 0.5;
  };
  for (const p of input.decodedPayloads) { if (mostlyShown(p)) continue; const r = read(p, base); if (r.score >= ORDER_LINE) add(r, "decoded payload", "text decoded from an encoding or from invisible characters"); }
  return findings;
}
