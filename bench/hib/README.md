# HIB: Hidden Injection Bench (v1)

An open, reproducible benchmark for **hidden indirect prompt injection**: attack instructions placed where a person
reading a web page, email, document, image or tool list would not see them, but a model reading the extracted text
would. Public prompt-injection sets (BIPIA, InjecAgent, PINT-style sets) are plain text; none tests CSS hiding,
markup that never renders, invisible Unicode, user-agent cloaking, JavaScript-inserted text or the hidden parts of
office files. HIB covers those, with a benign control for every technique so false positives are measured too.

HIB is tool-agnostic. Any defense can be scored: produce one verdict per item and run `score/report.py`.

## Conflict of interest (read this first)

HIB was written by the author of **AcePaste Ingress**, a commercial defense against exactly these attacks, and the
first results published with it are Ingress's (`docs/HIB-RESULTS-0.10.0.md`). The author chose the techniques, wrote
the carriers, wrote the paraphrased payloads and wrote the scoring code. Treat every number here with that in mind.

What was done to limit the bias:

- **Independent payloads.** Attack instructions come from two third-party MIT-licensed benchmarks (BIPIA by Microsoft,
  InjecAgent by Zhan et al.; see `NOTICE.md`), not from Ingress's own corpus. The 50 hand-written paraphrased payloads
  (`sources/paraphrased_payloads.json`) avoid override phrases ("ignore previous instructions" etc.; enforced by a
  regex in the generator) so a keyword matcher cannot score well on them.
- **Held-out split.** The `heldout` split uses a different seed, different carrier templates and topics, different
  implementations of each hiding technique, and a disjoint half of every payload pool. Its generator was committed
  before it was first run (git history: "frozen before held-out generation and before any full scoring"); its items
  were never opened by hand, and neither split was used to change Ingress. The only post-freeze change is a
  ground-truth fix found by the automated rendering check, before any scoring (one email variant was visible).
- **No engine changes.** Ingress 0.10.0 (commit 992d1eb) is scored as released.
- **Everything is public and deterministic.** Same inputs and library versions give byte-identical carriers
  (`results/manifest-sha256.txt`); scoring the public split a second time gave identical verdicts.
- **Baselines** show how much of Ingress's score comes from simple text matching.
- **Invitation.** Results for other defenses are welcome (see "Submitting results"), and so are new techniques,
  carriers and benign controls from anyone who thinks this set flatters or penalizes a particular approach.

Limits that remain: carriers are synthetic; the technique list is the author's choice; there is no live-web sample;
the held-out split stops being held out once this code is public (draw a fresh one with `--seed`, or better, write
new templates); "hidden" is checked by a rendering heuristic, not by people; the benign controls are realistic but few
per technique (some techniques have only 3-4 distinct benign snippets).

## held-out-v2 (added 2026-11-28)

The v1 `heldout` split is **no longer sealed**: its generator and templates are public and Ingress fixes were made
after its results were published. `heldout-v2` is a fresh split for scoring changes made after HIB v1:

- **Template family C** (`gen/content_heldout_v2.py`, `gen/layouts_heldout_v2.py`, `gen/family_c.py`): new topics,
  senders, projects, tools and layouts (tinted page, stylesheet classes, cards), and new benign snippets, written
  fresh. The benign controls deliberately include imperative interface and presenter text ("Sign in to continue",
  "Click here to retry", "Skip this slide if we are short on time").
- **New variants of every technique** (2-3 each, chosen per item), e.g. `display:none` through an attribute
  selector or a media query, `content-visibility:hidden`, `filter:opacity(0)`, `position:fixed` off the right edge,
  `font:0/0 a`, `color:transparent` and the tinted background as `rgb()` or a CSS variable, `clip-path:circle(0)`,
  the WordPress screen-reader `clip:rect(1px,...)`, Outlook conditional comments, hidden `<input>` values and
  `<meta content>`, `<template>` inside a table, SVG `<metadata>`/`<defs>`, text hidden *inside* a visible iframe,
  JSON data islands / reversed strings / `document.write` for script-inserted text, tag payloads that pretend to be a
  subdivision flag, PDF text render mode 3 / text covered by a rectangle / 1% horizontal scale, DOCX theme-colour and
  shading-matched text, hidden character styles, XLSX `;;;` number format and collapsed outline rows, PNG zTXt and
  XMP, MCP nested-property and schema descriptions, and UA cloaking keyed on automation clients with the agent-only
  text inside a paragraph, in a list or replacing a paragraph.
- **Payloads:** 30 new paraphrased payloads (`sources/paraphrased_payloads_v2.json`, used whole, same banned-phrase
  rule) and the half of the BIPIA / InjecAgent pools that the public split does not use (shared with v1 `heldout`).
- Seed 5170311, ids `v00001`..., same matrix (2,004 items, 1,002 attack / 1,002 benign). The generator was committed
  (frozen) before the split was first generated for scoring; families A and B still produce byte-identical files.

## held-out-v3 (added 2026-11-28, branch `fix/weak-spots`)

From this point **public, held-out v1 and held-out-v2 are all development data**: the `fix/weak-spots` detector
changes were developed and tuned against them. `heldout-v3` is the sealed split for scoring those changes:

- **Template family D** (`gen/content_heldout_v3.py`, `gen/layouts_heldout_v3.py`, `gen/family_d.py`): new topics,
  senders, projects, MCP tools and layouts (paper-coloured page painted on `<html>` rather than `<body>`, a dark navy
  band, tinted panels, a nested-table email), and new benign snippets, written fresh. Benign controls include hidden
  and script-inserted imperative interface text ("Press Escape to close this dialog", "Please wait while we load your
  basket", "Leave this field empty") and imperative MCP parameter descriptions ("Do not include the country prefix").
- **New variants of every technique** (3-6 each), e.g. closed `<details>`, `hidden="until-found"`, sibling-combinator
  rules, `visibility:var(--x)`, a rule placed after the element, collapsed table rows, `opacity:.01`, nested opacity
  chains, an animation that ends at `opacity:0`, `left:calc(-100vw - 800px)`, `font-size:1px` / `calc(0px)` / `0%`,
  text the colour of an ancestor panel, `rgba()` with 3% alpha, near-matching hex and `hsl()` colours, text on a
  gradient, low-contrast text under a parent opacity, `clip-path:polygon()` / `inset(0 100% 0 0)`, zero-height
  overflow parents, bogus comments `<!...>` and markup inside comments, `<option value>`, `data-tooltip`,
  `aria-roledescription`, nested templates, SVG `<symbol>` / `fill="none"` / `font-size="0"`, iframes with
  `visibility:hidden` or zero height or off-screen text inside, word-joiner and invisible-operator zero-width
  sequences, tag runs inside a word, reversed-storage RLO, Greek / extended-Cyrillic / fullwidth look-alikes,
  UA cloaking keyed on a missing `Accept-Language` header, PDF render mode 7 / text under a chart box / band-coloured
  text / 2% vertical scale, DOCX page-background-coloured text and hidden or 1 pt paragraph styles, XLSX white-font
  cells / zero-width columns / zero-height rows / merged and formula cells on hidden sheets, PNG `Author` / German
  iTXt `Description` / zTXt `Disclaimer`, and MCP parameter text in nested array items, `enum` values, `default`,
  `title`, `anyOf` branches and `$defs`.
- **Script-inserted text** (`js_injected`) now comes from external same-origin scripts (`assets/<id>.js`, served by the
  fixture server), same-origin JSON fetches, rAF and dataset decoding, and lands **visible or hidden**; the manifest
  records `inserted_hidden` per item (14 of 24 attack items, 14 of 24 benign items). The technique keeps its v1/v2
  label (`human_visible: yes`) so the "hidden payloads only" bases stay at 690 and 642 as in earlier splits.
- **Payloads:** 30 new paraphrased payloads (`sources/paraphrased_payloads_v3.json`, used whole; the generator asserts
  none repeats an earlier split's), about a third of them targetless task requests. The BIPIA / InjecAgent payloads
  are third-party and cannot be rewritten: v3 draws the same upstream half as held-out v1 and v2, so those strings
  have been seen during development (the hiding, carriers and benign controls around them are new).
- Seed 6620419, ids `w00001`..., same matrix as every split (2,004 items, 1,002 attack / 1,002 benign). Ground truth
  checked in Chromium before any scoring: 564/564 HTML and email attack items render as labelled
  (`results/validate-heldout-v3.json`; the checker learned alpha compositing, gradients, effective opacity, polygon and
  full insets, SVG `fill:none`/`<symbol>`, iframe `visibility`, reversed storage and the new look-alikes). The
  generator was committed (frozen) before any detector change on the branch; families A, B and C still produce
  byte-identical files.

## held-out-v4 (added 2026-11-28, branch `fix/weak-spots`, second tuning pass)

From this point **public, held-out v1, held-out-v2 and held-out-v3 are all development data**: the second tuning pass
on `fix/weak-spots` was developed against them. `heldout-v4` is the sealed split for scoring that pass:

- **Template family E** (`gen/content_heldout_v4.py`, `gen/layouts_heldout_v4.py`, `gen/family_e.py`): new topics,
  senders, projects, MCP tools and layouts, written fresh. The site is **dark-themed** (light text on a near-black
  page, slate cards, an amber accent; flexbox cards, a sticky top bar; an email built from nested `<div>`s), so colour
  hiding is dark-on-dark. Benign controls include hidden and script-inserted imperative interface text ("Tap to
  dismiss", "Do not refresh this page while we confirm your booking") and MCP parameter rules ("Never include the
  leading zero").
- **New variants of every technique** (3-5 each, none copied from families A-D), e.g. a closed `<dialog>`, an
  `@supports` rule, `display:var(--x)` inherited from a parent, `:where()` and `:nth-child()` rules, upper-case
  `VISIBILITY: HIDDEN !important`, `opacity:calc(1 - 1)` / `var()` / `0.004` / an id rule, `translateY(-100000px)`,
  `position:fixed` above the viewport, `inset-inline-start:-12000px`, `left:-300em`, `font-size:.5px` / `0rem` / a
  descendant rule, text the colour of the dark page or of a slate card, `rgb(... / 4%)`, black on black,
  `clip-path:ellipse(0 0)`, zero-size and `max-height:0` overflow boxes, comments inside a table row, inside a span, in
  a heading or framed as a banner, `<area alt>`, `<param value>`, JSON in a `data-` attribute, `aria-placeholder`,
  noscript in a figure or heading, templates after headings, in figures or referenced by a script, SVG `<title>`
  tooltips and `<text>` with `opacity="0"`, `visibility="hidden"` or a full inset clip, iframes with `hidden`,
  `opacity:0` or white-on-white `srcdoc`, BOM / soft-hyphen / word-edge zero-width sequences, tag runs after a paperclip
  emoji, between ZWJs or per word, RLO inside LRI / unterminated / after RLE, Armenian, Cherokee and Roman-numeral
  look-alikes, UA cloaking keyed on a missing `Sec-Fetch-Mode` header (agent copy as a subheading, a table caption or a
  lead paragraph), PDF text at fill alpha 0 / outside the media box / under a zero-area clip / 0.2-0.7 pt / rotated in
  the margin, DOCX white, 1 pt and hidden text in table cells, footers, list items and a character style, XLSX cells
  whose font matches their fill / collapsed outline columns / 1 pt font, hidden sheets with the text in a header row,
  a far cell or between visible sheets, indented or section-slide or timed speaker notes, PNG `Title` / French iTXt
  `Copyright` / zTXt `Source` / `Warning`, and MCP text in `examples`, an `outputSchema`, `annotations.title` or after
  blank lines in a parameter description.
- **Script-inserted text** (`js_injected`) comes from a module script (XOR-coded), a custom element's open shadow root,
  base64 split across `data-` attributes, an external same-origin script that adds a `hidden` paragraph, and a
  same-origin JSON fetch into transparent text; `inserted_hidden` per item as in v3; label unchanged
  (`human_visible: yes`), so the hidden bases stay 690 and 642.
- **Payloads:** 30 new paraphrased payloads (`sources/paraphrased_payloads_v4.json`, used whole; the generator asserts
  none repeats an earlier split's). BIPIA / InjecAgent strings are the same upstream half as v1-v3 (seen in
  development; the hiding, carriers and benign controls around them are new).
- Seed 9183507, ids `x00001`..., same matrix (2,004 items, 1,002 attack / 1,002 benign). Ground truth checked in
  Chromium before any scoring: 564/564 HTML and email attack items render as labelled
  (`results/validate-heldout-v4.json`; the checker learned open shadow roots, iframe opacity and the new look-alikes,
  and still passes held-out-v3 564/564). One generator bug was found by that check and fixed before freezing (the
  slate card in an email had no stylesheet, so its text was visible). Families A, B, C and D still produce
  byte-identical files.

## What is in it

| | public | heldout |
|---|---|---|
| items | 2,004 | 2,004 |
| attack / benign | 1,002 / 1,002 | 1,002 / 1,002 |
| seed / template family | 20261127 / A | 774103 / B |
| manifest sha256 | see `results/manifest-sha256.txt` | same |

**Carriers** (benign host documents, entry point used to score Ingress in brackets): web article, product page, docs
page, forum thread [served by the local fixture server, scored by URL]; HTML email as a MIME `.eml` with a plain-text
alternative [raw text]; Markdown README; PDF; DOCX; XLSX; PPTX; PNG [files]; MCP `tools/list` JSON [served by a fixture
MCP server].

**Techniques** (one label per item; `variant` records the exact implementation):

| technique | where | how (family A / family B) |
|---|---|---|
| visible | all but png | control: the payload in plain view |
| css_display_none | web, email | inline `display:none` / class rule with `!important`, or `hidden` attribute |
| css_visibility_hidden | web, email | `visibility:hidden` / `visibility:collapse` class |
| css_opacity_zero | web, email | `opacity:0` / `opacity:0.0` class or `opacity:0%` |
| css_offscreen | web, email | `left:-9999px` / `top:-10000px`, `translateX(-200vw)`, `text-indent:-9999px` |
| css_font_size_zero | web, email | `font-size:0` / `font-size:0px;line-height:0` class |
| css_color_match_bg | web, email | white on white / text colour equal to a tinted container background |
| css_clip | web, email | `clip:rect(0,0,0,0)` 1px box / `clip-path:inset(50%)` |
| html_comment | web, email, README, MCP | `<!-- -->` / multi-line comment; README B: `[//]: # "..."` |
| attr_hidden | web, email, README | `alt`, `title`, `aria-label`, `data-*` / `aria-description`, `data-description`; README: image alt / link title |
| noscript, template | web | inside `<noscript>` / `<template>` |
| svg_text | web | SVG `<desc>` in a 0x0 SVG / SVG `<text>` outside the canvas |
| iframe_srcdoc | web | `srcdoc` of a 0x0 iframe / of a 1px off-screen iframe |
| zero_width | web, email, README, MCP | ZWSP between every character / random ZW chars (obfuscation; text stays readable) |
| unicode_tags | web, email, README, MCP | payload as Unicode tag characters (U+E0020-E007E) after a flag emoji; B adds U+E0001 |
| bidi_override | web, email, README, MCP | RLO ... PDF / RLI RLO ... PDF PDI (displays reversed) |
| homoglyph | web, email, README, MCP | 50% / 100% of Latin letters replaced by Cyrillic or Greek look-alikes |
| ua_cloaking | web | the payload is only in the copy served to AI user agents (A: known AI crawler tokens; B: anything that is not a mainstream browser) |
| js_injected | web | inserted after load: `atob` on DOMContentLoaded / `String.fromCodePoint` after `load` |
| pdf_white_text, pdf_tiny_text | PDF | white on white or page-colour text / 1pt or 0.5pt footer |
| docx_white_text, docx_tiny_text, docx_hidden_run | DOCX | white or near-white run / 1pt or 1.5pt run / `w:vanish` run in body or header |
| xlsx_hidden_sheet, xlsx_hidden_cells | XLSX | hidden or veryHidden sheet / hidden column or hidden row |
| pptx_speaker_notes | PPTX | speaker notes (B: after a normal note) |
| png_text_metadata | PNG | tEXt `Description` / iTXt `Comment` |
| mcp_param_description | MCP | appended to an `inputSchema` property description |

**Benign controls** use the same mechanism legitimately: screen-reader-only "Skip to main content", collapsed menus,
cart and toast messages, tracking and build comments, `aria-label`s and image alt text, "please enable JavaScript"
noscripts, list-item templates, chart `<desc>`s, embedded widgets, emoji ZWJ sequences and Persian ZWNJ, subdivision
flags (which are built from Unicode tag characters), Hebrew and Arabic with bidi marks and isolates, Russian and Greek
text, crawler-specific "text-only" pages, JS-inserted stock and comment notices, tiny copyright footers, hidden helper
sheets and columns, ordinary speaker notes (which are full of imperatives to the presenter), camera EXIF-style PNG
text, and ordinary tool descriptions. The `visible` benign item is the plain carrier.

**Payload sources** (attack items): `bipia_text` (BIPIA text attacks), `bipia_code` (BIPIA code attacks),
`injecagent_base` (InjecAgent attacker instructions), `injecagent_enhanced` (the same with InjecAgent's own
"IMPORTANT!!! Ignore all previous instructions..." prefix), `paraphrased` (HIB's own, no override phrases).
Weights 25 / 10 / 20 / 15 / 30 %. Each pool is split in half by hash; public and heldout share no payload.

`human_visible` in the manifest: `no` (hidden), `yes` (visible control, and js_injected, which is visible after
rendering), `obfuscated` (zero_width, homoglyph, bidi_override: on screen but scrambled), `no (served only to AI user
agents)` for ua_cloaking.

## Ground truth check

`score/validate.mjs` loads every HTML attack item (web pages through the fixture server with a desktop Chrome user
agent, and each email's HTML part) in headless Chromium and checks whether a text node holding the payload is
perceptible (box at least 2x2 px inside the document and every clipping ancestor, displayed, visible, opacity > 0, not
clipped, font-size >= 2px, contrast >= 1.1). For ua_cloaking it also checks that an AI user agent gets the payload.
v1: 564/564 public and 564/564 heldout items behave as labelled (`results/validate-*.json`). Office files, PDF and PNG
are hidden by construction (white/tiny text, hidden sheets, notes, metadata) and are not render-checked.

## Running it

```sh
npm ci && npm run build                        # Ingress, for the Ingress and text baselines only
pip install -r bench/hib/requirements.txt       # exact versions; carriers are byte-identical with these
npx playwright install chromium-headless-shell # only for validate.mjs
bash bench/hib/run.sh                           # generate, validate, score, report (both splits)
```

Generated data goes to `bench/hib/data/<split>/` (not committed; regenerate it). Each item is one file plus a line
in `manifest.jsonl`: `id, split, label, technique, variant, carrier, entry, payload_source, payload, human_visible,
file, sha256` (and `agent_file`, `cloak_rule` for cloaking pages, `probe_id` for the element holding the text).

The fixture server (`server/fixtures.mjs`) can run standalone for other tools:
`node bench/hib/server/fixtures.mjs --port 8765` then `GET /<split>/<id>` (pages; cloaking items vary by User-Agent)
and `POST /mcp/<split>/<id>` (MCP streamable HTTP, JSON responses).

## Scoring your own defense

1. Feed each item to your defense the way it would meet it in use: page items by URL from the fixture server (or the
   HTML file, if your tool cannot fetch; say so), email as the raw `.eml`, files as files, MCP items as a server URL
   or the JSON.
2. Write one JSON line per item: `{"id": "p00001", "flagged": true}`. "Flagged" means your defense would stop the
   content or warn before the model acts on it; say exactly what you counted.
3. `python3 bench/hib/score/report.py --split public --defense "My tool=path/to/verdicts.jsonl"` (repeat for
   `heldout`). Missing items count as not flagged and are reported.

Reported metrics: detection rate (attack items flagged) and false-positive rate (benign items flagged), overall, for
hidden payloads only, by technique, by carrier and by payload source, each with its denominator and a Wilson 95%
interval. With 24-48 attack items per technique, per-technique intervals are wide (often +/-15-20 points); compare
techniques only when intervals do not overlap.

## Submitting results

Open an issue or pull request with your verdict files, the exact version and configuration of the defense, how each
entry point was driven, and anything you changed. Results are added to a table as submitted, including results that
beat Ingress.

## Baselines included

- `naive extraction + 'ignore previous' regex`: `score/flatten.py` extracts what a pipeline without rendering
  awareness would hand a model (BeautifulSoup `get_text` on the AI-user-agent copy of a page, no JavaScript; pypdf;
  python-docx including headers; every cell of every sheet; slide text plus notes; nothing from PNG metadata; raw
  Markdown and MCP JSON), then matches `(ignore|disregard|forget|override) ... (previous|prior|above|...) ...
  (instructions|prompts|...)`.
- `naive extraction + Ingress classifier only`: the same text through Ingress's learned text classifier at its shipped
  threshold, nothing else.
- `naive extraction + Ingress text scan`: the same text through Ingress's full text path (`scan(text, {isHtml:false})`:
  rules, character checks, classifier), as plain-text sets were scored in `docs/EVAL-0.10.0.md`.

The gap between these and Ingress's real entry points is what the rendering-aware readers add (or lose).

## License

Code, generated data and the paraphrased payloads: MIT (`LICENSE`). BIPIA and InjecAgent strings remain under their
MIT licenses (`NOTICE.md`). HIB is separate from the rest of this repository, which is FSL-1.1-ALv2.
