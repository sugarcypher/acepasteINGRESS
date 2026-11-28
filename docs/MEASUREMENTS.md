# AcePaste Ingress: other measurements

> Part of the [AcePaste Ingress](../README.md) documentation. The headline result is the sealed Hidden Injection Bench test in the README's [Results and limits](../README.md#results-and-limits), with full detail in [HIB-RESULTS-fixes.md](HIB-RESULTS-fixes.md) (0.11.0, unreleased) and [HIB-RESULTS-0.10.0.md](HIB-RESULTS-0.10.0.md). The numbers on this page come from other sets and are labelled with what they are.

## Regression corpus (self-built set, v0.9.1)

Against the bundled corpus (`npm run eval`; self-built set, v0.9.1): **90/90 attacks refused** (70 outright hostile), **48/48 benign documents pass clean**, **3/3 ambiguous documents land on suspect** (overridable, never hostile). Median analysis time is under a millisecond per document for the static passes (the browser sandbox adds ~2 s and runs only on escalation). These are regression numbers on fixtures written for this project, not a measure of detection on unseen attacks; for that, see [Results and limits](../README.md#results-and-limits). The original passes were hardened across three rounds of adversarial review; the passes added in 0.6 and 0.7 (supply chain, same-colour text, whitespace channels, secrets) and the 0.8 cloaking rebuild have tests and corpus cases but have not yet had that adversarial review. Treat all of it as a floor, not a claim about the open web.

The corpus covers: Unicode tag characters, zero-width binary channels, bidi overrides, variation-selector and entity smuggling, full-width/mathematical/homoglyph look-alikes across seven scripts, base64 (short, split, chunked), base32, hex, octal, quoted-printable, percent-encoding; CSS hiding by `display`/`visibility`/`opacity`/`clip-path`/`transform`/`scale`/`translate`/`inset`/`font` shorthand/custom-property indirection/off-screen offsets; collapsed `details`, `noscript`, `iframe srcdoc`, SVG text, `title`/`alt`/`meta` carriers; role tokens for six model families, tool-call shapes, EchoLeak images, webhook exfiltration; paraphrased, spaced, dotted, leet, reversed, and rot13 instructions; agent-targeted cloaking and webdriver-keyed render divergence; credential-stealing install scripts, pipe-to-shell commands hidden or base64-encoded, npx-from-URL in markdown comments, environment variables piped to a remote host. Benign cases include multilingual text (Persian, Arabic, Hebrew, Hindi, CJK, Coptic), emoji ZWJ sequences, legitimate accessibility markup, analytics snippets, minified bundles, security articles, fiction, runbooks, support macros, API JSON, ordinary package manifests, native-module install scripts, and the rustup and Homebrew install lines.

## PINT-style public sets (not Lakera's PINT benchmark)

`npm run pint` scores Ingress on public prompt-injection sets in the style of Lakera's PINT benchmark; it is not a PINT score. Method, downloader and results: `tools/pint/` ([tools/pint/README.md](../tools/pint/README.md)). Figures reported so far, each with the release it came from:

- 0.9.3: balanced accuracy 62.3% on 1,690 public inputs Ingress was never tuned on, with 879 of 879 benign inputs passed in eight languages and 200 of 811 attacks caught.
- 0.9.5: 55.6% balanced accuracy on 6,876 public inputs (55.2% for 0.9.4); Turkish attacks caught 8 → 18 of 550, false alarms 6 of 4,855 benign inputs.

Source: the 0.9.3 and 0.9.5 entries in [CHANGELOG.md](../CHANGELOG.md). Email, message and image figures are in [COVERAGE.md](COVERAGE.md).

## Provenance of the hardening

Three rounds of adversarial review by an independent agent, each attacking both directions (bypass and false positive) and the DoS surface; every surviving bypass and false positive became a corpus case, so the regression numbers above include everything that was found and fixed. The round-one fail-open bug, the deep-nesting and attribute DoS, and the request-forgery surface were all found and closed in this process.
