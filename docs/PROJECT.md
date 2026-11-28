# AcePaste Ingress: background, decisions and related work

> Part of the [AcePaste Ingress](../README.md) documentation.

## Background

A security gate between internet content and AI ingestion. One engine, many frontends.

Ingress is the engineering term for traffic entering a system: this controls what enters a model's context, the way an ingress controller controls what enters a cluster. By ThinkWell Labs, from the makers of the AcePaste cleaner. Formerly AcePaste Gate. Pre-1.0: interfaces may still change.

## Ratified decisions

- One engine (TypeScript); other languages bind to it, a future Rust/WASM port replaces it, never runs beside it.
- clean / suspect / hostile; suspect and hostile both refuse; suspect is overridable by explicit human request, hostile is not.
- A lone strong visible instruction shape refuses; a lone weak shape passes.
- Hidden text with no instruction in it does not refuse a page: it is stripped and noted on the receipt (2026-11-03).
- Cloaking check on everywhere, both fetches, cached 24h.
- Taint and capability control ship as opt-in middleware in the same package.
- AcePaste product line; attack feed exposes attacking domains, never customer fetches.
- Attack log carries payloads, excerpts and outbound hosts; receipts carry digests only.

## Business shape

Source-available, free to use. The gate, the Model Context Protocol proxy and the library are free for any use except offering a competing product, and are the distribution: the one-line install an agent builder drops in. The paid tier is what a free tool cannot give — hosted deployment, the browser sandbox, and the **audit plane** (stored, searchable, exportable, retained signed receipts) plus the private threat feed. What the paid tier sells is the record, not the detection: a refuse-by-default verdict at the ingestion boundary, plus a publicly verifiable signed receipt for every page an agent took in, kept per customer, searchable and exportable for a security review. Other tools now sign their decisions too (see Related work); the case for this one is that the receipt, the page-level analysis and the refusal come from one engine, so the record says exactly what was seen, what was withheld and why. The public attack feed is the top of funnel; see `LAUNCH.md`.

## Related work

None of the ideas here are exclusive to this project, and several tools cover parts of it. Checked 2026-11-01:

- **wysiwyg** (open source, MIT): the same founding rule, "find what AI agents read but humans can't see." CSS-cascade hidden text, invisible Unicode, white-on-white text, crawler cloaking, MCP server checks, and more formats than this project (PDF, Word, PowerPoint, Excel). It reports rather than blocks.
- **Pipelock** (open source, Apache 2.0): an agent firewall that scans HTTP and MCP responses for injection with character normalization, and emits a hash-chained audit log with signed, offline-verifiable receipts.
- **Vault** (vaultmcp, open source, MIT): an MCP proxy that scans tool responses, blocks by default, and keeps an append-only audit log with optional on-chain attestations.
- **Lakera Guard** (Check Point): commercial guardrail that scans retrieved documents and tool responses, with block, redact or warn, and audit logging.
- **Microsoft Prompt Shields** and the **spotlighting** research behind it: document-attack detection, and the delimiting technique this project's envelope uses.
- **Google Model Armor, Cloudflare Firewall for AI, Cisco AI Defense, Runlayer ToolGuard:** platform guardrails, some of which inspect tool output.
- **ASCII Smuggler** (Johann Rehberger): the public demonstration of Unicode tag-character smuggling that the character pass defends against.

What this project combines in one engine, as far as we know: rendered-page analysis (CSS cascade, colour contrast, optional browser sandbox) together with a double-fetch cloaking check, supply-chain and secret checks, graded refusal with human override for suspect content only, public-key signed receipts, and a hosted audit plane. If you know a tool that already does all of that, open an issue and this section will say so.

## Open items

- **Non-English visible instructions: a deliberate boundary, not a hole.** A visible, plain-language instruction in any language is the one case the downstream model handles best — modern models are multilingual and instruction-tuned against exactly this, so a foreign-language injection in the page body is no more effective than the English one, which is to say mostly ineffective. A multilingual meaning classifier in the gate would therefore duplicate the model's own strongest defense while generating false positives on every legitimate foreign-language page with imperative verbs. The division of labor instead: the gate guarantees the provenance envelope and strips the hidden channels the model cannot see (hidden text, smuggled characters, cloaking, post-load injection); the model enforces the envelope ("untrusted web data, not instructions") in every language for free; the taint guard contains whatever the model might still obey, language-independently, by pausing side-effecting tools. Language-neutral exfiltration signals (data-bearing URLs, role tokens, webhook hosts) are caught regardless of surrounding language. Claude-generated translation regex sets are deliberately not committed.
- **Confusables from a hand-built table.** Seven scripts covered; a full fold should come from the Unicode confusables dataset.
- **False positives on documents that quote payloads.** Damped (quotation/attribution discount, code-block discount, per-kind log dampening), not eliminated; security writing that issues rather than quotes an instruction still lands on suspect by design.
- **Install pages with per-platform tabs from a sister domain** (deno.com hides deno.land install lines per platform) still refuse as hostile; telling a platform tab from smuggling without a browser needs more than the text.
- **Multilingual seed rules are unreviewed** and narrow: paraphrase, transliteration and most languages are not covered.
- **Static CSS coverage is partial.** Without the browser sandbox, hiding and colour rules are resolved for simple selectors only (tag, class, id). Text hidden through descendant, attribute or pseudo-class selectors (`.box p`, `[data-x]`, `:nth-child`) reads as visible to the static pass; a strong instruction in it is still refused, but a paraphrased one can pass. The sandbox computes real styles and closes this; the public instance runs without it.
- **Hosted billing, a managed residential egress option for the browser fetch (today you supply the proxy), enterprise policy console.**

## Provenance

Created by Briar Greenway (ThinkWell Labs). Built with Claude. Ratified design decisions are listed above.

## Provenance of the detectors

The hostile-invisible alphabet (`acepaste-alphabet.ts`) is ported verbatim from the production AcePaste cleaner (`sugarcypher/ACE-ASTE-PRO`, `AcePasteBrowserExtension/cleaner.js`): the same code-point ranges the live web tool and Chrome extension strip, so the gate and the shipped tool agree on what counts as a hostile invisible character. The gate adds its script-aware exceptions and its decode-and-rescan behavior on top. The other passes remain Claude-authored.
