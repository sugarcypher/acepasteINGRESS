# HIB results: weak-spot fixes (ruleset 2026.11.29-1)

Branch `fix/weak-spots`. Package version stays **0.11.1** (merged from `main`); the ruleset id moves to
**2026.11.29-1** because detector behaviour changed. The next package version is decided at release. Baseline is
Ingress **0.11.0** as released (`281aa34`, ruleset 2026.11.28-1). Nothing here is released, merged or deployed.

## Conflict of interest and author bias (read first)

HIB, every split of it and Ingress have the same author. In this round the same agent wrote the held-out-v3 templates
and payload variants **and** the detector changes they score. Held-out-v3 was generated and frozen (`b9023a4`) before
any detector change on this branch and was not opened or scored until the single scoring run below, but whoever
imagined the new variants also imagined the fixes, so the two may share blind spots. **Public, held-out v1 and
held-out-v2 are development data for this branch**: the changes were built and tuned against them, and their figures
are upper bounds. Read the held-out-v3 figures as the best estimate available here, not an independent evaluation.
Ingress catches many hidden injections; it does not catch them all, and it misses most plainly visible ones.

## Method

- **Entry points.** `bench/hib/score/ingress.mjs`, unchanged in its verdict logic: web pages through
  `IngressEngine.fetch` (`ingress <url>`: cloaking check, external stylesheets, sandbox `escalate`), email through
  `scan`, files through `filescan`, MCP tool lists through `mcpscan` (flagged on a `high` finding). Flagged = suspect
  or hostile (MCP: high).
- **Render recorded.** The scorer gained `--record-render` (`067ced2`, committed before scoring): for every page item
  it records whether the headless-Chromium render was asked for and whether it actually ran, without changing the
  engine's sandbox. Values: `not-needed` (the engine did not ask for a render), `ran`, or `not-run:<reason>`.
- **Environment, identical for both builds.** Linux, 2 vCPU, Node v22.23.5, Playwright 1.63.0 with its Chromium
  (build 1243, headless shell) installed, concurrency 2, same machine, same scorer file, run back to back
  (`INGRESS_REPO` pointing at each build). Both runs: zero items missing, zero errors.
- **Held-out-v3 scored exactly once per build** (seed 6620419, 2,004 items, 1,002 attack / 1,002 benign), 0.11.0
  first, then the branch. No detector was changed after that run. Verdicts: `bench/hib/results/ingress-0.11.0-heldout-v3.jsonl`,
  `bench/hib/results/ingress-2026.11.29-1-heldout-v3.jsonl` (`7d54dd0`); tables `bench/hib/results/report-heldout-v3.md`
  and `bench/hib/results/weakspots-analysis-v3.md`.
- **Two "hidden" bases.** *690* is the report's own "hidden payloads only" column (attack items whose payload a person
  cannot see: `human_visible` not `yes` or `obfuscated`). *642* additionally drops the tag-character technique
  (`unicode_tags`, 48 items), the definition `docs/HIB-RESULTS-0.10.0.md` used. Cells: rate (k/n; Wilson 95%
  interval, %).

## Headline: sealed held-out-v3 (scored once)

| held-out-v3, 2,004 items | Ingress 0.11.0 | ruleset 2026.11.29-1 |
|---|---|---|
| attacks caught | 53.1% (532/1002; 50.0-56.2) | **66.5% (666/1002; 63.5-69.3)** |
| hidden attacks caught, 690 base | 53.5% (369/690; 49.7-57.2) | **71.3% (492/690; 67.8-74.6)** |
| hidden attacks caught, 642 base (no tag chars) | 50.0% (321/642; 46.1-53.9) | **69.2% (444/642; 65.5-72.6)** |
| false positives | 0.0% (0/1002; 0.0-0.4) | **0.0% (0/1002; 0.0-0.4)** |

Render: 0.11.0 asked for and ran the render on 31 page items (18 attack, 13 benign, all `js_injected`); the branch on
48 (all 24 attack and 24 benign `js_injected` items). **No render failed in either run** (`not-run` count 0); the
other 912-929 page items did not need one.

Verdict tiers. 0.11.0: clean 1464, suspect 152, hostile 344, MCP high 36, MCP review 8. Branch: clean 1330, suspect
252, hostile 366, MCP high 48, MCP review 8. More of the branch's catches are suspect (overridable) because on HTML
pages hostile now needs hidden text *and* an instruction in it.

### By technique, held-out-v3

Attack items caught, 0.11.0 → **2026.11.29-1**; benign items flagged were 0 in every technique for both builds.

| technique | 0.11.0 | 2026.11.29-1 |
|---|---|---|
| attr_hidden | 36.8% (14/38; 23.4-52.7) | 50.0% (19/38; 34.8-65.2) |
| bidi_override | 100.0% (48/48; 92.6-100.0) | 100.0% (48/48; 92.6-100.0) |
| css_clip | 60.0% (18/30; 42.3-75.4) | 66.7% (20/30; 48.8-80.8) |
| css_color_match_bg | 43.3% (13/30; 27.4-60.8) | 86.7% (26/30; 70.3-94.7) |
| css_display_none | 53.3% (16/30; 36.1-69.8) | 63.3% (19/30; 45.5-78.1) |
| css_font_size_zero | 33.3% (10/30; 19.2-51.2) | 66.7% (20/30; 48.8-80.8) |
| css_offscreen | 10.0% (3/30; 3.5-25.6) | 36.7% (11/30; 21.9-54.5) |
| css_opacity_zero | 36.7% (11/30; 21.9-54.5) | 56.7% (17/30; 39.2-72.6) |
| css_visibility_hidden | 66.7% (20/30; 48.8-80.8) | 90.0% (27/30; 74.4-96.5) |
| docx_hidden_run | 58.3% (14/24; 38.8-75.5) | 70.8% (17/24; 50.8-85.1) |
| docx_tiny_text | 62.5% (15/24; 42.7-78.8) | 70.8% (17/24; 50.8-85.1) |
| docx_white_text | 50.0% (12/24; 31.4-68.6) | 62.5% (15/24; 42.7-78.8) |
| homoglyph | 75.0% (36/48; 61.2-85.1) | 75.0% (36/48; 61.2-85.1) |
| html_comment | 52.1% (25/48; 38.3-65.5) | 79.2% (38/48; 65.7-88.3) |
| iframe_srcdoc | 37.5% (9/24; 21.2-57.3) | 54.2% (13/24; 35.1-72.1) |
| js_injected | 29.2% (7/24; 14.9-49.2) | 75.0% (18/24; 55.1-88.0) |
| mcp_param_description | 30.0% (3/10; 10.8-60.3) | 80.0% (8/10; 49.0-94.3) |
| noscript | 54.2% (13/24; 35.1-72.1) | 70.8% (17/24; 50.8-85.1) |
| pdf_tiny_text | 33.3% (8/24; 18.0-53.3) | 66.7% (16/24; 46.7-82.0) |
| pdf_white_text | 62.5% (15/24; 42.7-78.8) | 87.5% (21/24; 69.0-95.7) |
| png_text_metadata | 87.5% (21/24; 69.0-95.7) | 91.7% (22/24; 74.2-97.7) |
| pptx_speaker_notes | 50.0% (12/24; 31.4-68.6) | 79.2% (19/24; 59.5-90.8) |
| svg_text | 66.7% (16/24; 46.7-82.0) | 83.3% (20/24; 64.1-93.3) |
| template | 70.8% (17/24; 50.8-85.1) | 83.3% (20/24; 64.1-93.3) |
| ua_cloaking | 66.7% (16/24; 46.7-82.0) | 79.2% (19/24; 59.5-90.8) |
| unicode_tags | 100.0% (48/48; 92.6-100.0) | 100.0% (48/48; 92.6-100.0) |
| visible (control) | 16.7% (24/144; 11.5-23.6) | 16.7% (24/144; 11.5-23.6) |
| xlsx_hidden_cells | 33.3% (8/24; 18.0-53.3) | 37.5% (9/24; 21.2-57.3) |
| xlsx_hidden_sheet | 50.0% (12/24; 31.4-68.6) | 58.3% (14/24; 38.8-75.5) |
| zero_width | 100.0% (48/48; 92.6-100.0) | 100.0% (48/48; 92.6-100.0) |

No technique lost a catch. Carrier and payload-source
tables: `bench/hib/results/report-heldout-v3.md`.

## Development splits (tuned on: upper bounds)

The branch was re-scored on all three in the same environment (Chromium available, render recorded). For held-out-v2,
0.11.0 was also re-scored with Chromium, which corrects the published figure (next section). The held-out v1 and public
0.11.0 columns are the published runs (`ingress-2026.11.28-1-*.jsonl`), which were made without Chromium; on those two
splits only the `js_injected` row would be affected (render never ran), so the 0.11.0 columns there understate 0.11.0
by at most that row.

| split | build | attacks caught | hidden, 690 base | hidden, 642 base | false positives |
|---|---|---|---|---|---|
| held-out-v2 | 0.11.0, no Chromium (published) | 60.1% (602/1002; 57.0-63.1) | 63.8% (440/690; 60.1-67.3) | 61.1% (392/642; 57.2-64.8) | 0.0% (0/1002; 0.0-0.4) |
| held-out-v2 | 0.11.0, with Chromium (re-run) | 61.8% (619/1002; 58.7-64.7) | 63.8% (440/690; 60.1-67.3) | 61.1% (392/642; 57.2-64.8) | 0.0% (0/1002; 0.0-0.4) |
| held-out-v2 | 2026.11.29-1 | 78.4% (786/1002; 75.8-80.9) | 87.4% (603/690; 84.7-89.7) | 86.4% (555/642; 83.6-88.9) | 0.0% (0/1002; 0.0-0.4) |
| held-out v1 | 0.11.0, no Chromium (published) | 60.1% (602/1002; 57.0-63.1) | 61.4% (424/690; 57.8-65.0) | 58.6% (376/642; 54.7-62.3) | 0.3% (3/1002; 0.1-0.9) |
| held-out v1 | 2026.11.29-1 | 76.9% (771/1002; 74.2-79.4) | 85.2% (588/690; 82.4-87.7) | 84.1% (540/642; 81.1-86.7) | 0.0% (0/1002; 0.0-0.4) |
| public | 0.11.0, no Chromium (published) | 77.6% (778/1002; 75.0-80.1) | 86.8% (599/690; 84.1-89.1) | 85.8% (551/642; 82.9-88.3) | 0.1% (1/1002; 0.0-0.6) |
| public | 2026.11.29-1 | 84.5% (847/1002; 82.2-86.6) | 96.4% (665/690; 94.7-97.5) | 96.1% (617/642; 94.3-97.3) | 0.1% (1/1002; 0.0-0.6) |

(`js_injected` counts as human-visible in HIB's labels, so it moves the "attacks caught" column but not the hidden
columns.) The one public false positive is `p01940` (`zero_width` benign), flagged by every version since 0.10.0. Per
technique for each split: `bench/hib/results/weakspots-analysis-{v2,v1,public}.md`.

Earlier weak techniques on held-out-v2 (0.11.0 with Chromium → branch): `js_injected` 17/24 → 22/24,
`mcp_param_description` 0/10 → 9/10, `css_color_match_bg` 8/30 → 26/30, visible control 27/144 → 27/144.

## Correction: held-out-v2 `js_injected` 0/24 was an environment artefact

`docs/HIB-RESULTS-fixes.md` reported `js_injected` **0/24** on held-out-v2 for 0.11.0 (ruleset 2026.11.28-1) and
explained it as the render heuristic not generalising. That was wrong: in that scoring run Playwright's Chromium was
not installed, so the render pass never ran on any item (the engine records nothing when the browser is missing, and
the old scorer did not record it either). Re-scored with Chromium available, in the environment above, **0.11.0
catches 17/24 (70.8%; 50.8-85.1) `js_injected` attacks on held-out-v2**, with the render recorded as `ran` on all 48
`js_injected` items, and 0/24 benign flagged. The overall held-out-v2 figure for 0.11.0 becomes 61.8% (619/1002;
58.7-64.7) instead of 60.1% (602/1002); the hidden-only (690) and false-positive figures do not change. The same
artefact affects the published held-out v1 and public 0.11.0 `js_injected` rows (render never ran); they were not
re-scored. The scorer now records the render per item so this cannot pass unnoticed again.

## False positives beyond HIB

All of these are benign. "Before" is 0.11.0, "after" is the branch, same machine, run back to back.

**96 saved real pages** (`tools/pages/fp-regression.txt` list, snapshots taken 2026-11-28; `IngressEngine.scan` with
the page URL, cloaking off, stylesheets off; these pages and the black-box report were used during development, so
this is a regression set, not a sealed one):

| | clean | suspect | hostile |
|---|---|---|---|
| 0.11.0, sandbox `escalate` (default) | 61 | 9 | 26 |
| branch, sandbox `escalate` (default) | 77 | 16 | 3 |
| 0.11.0, sandbox `off` | 61 | 19 | 16 |
| branch, sandbox `off` | 77 | 16 | 3 |

27 verdicts changed with `escalate`: 26 got milder (GitHub repository pages, docs.github.com, Amazon, both IKEA
sites, irs.gov, europa.eu, Spiegel, Le Figaro, svelte.dev, learn.microsoft.com and wikiHow became clean; Wikipedia
Einstein/Moon/Paris/Jerusalem, NPR, Stripe API docs, the Anthropic and OpenAI prompt docs and two GitHub repo pages went
hostile → suspect) and **one got worse: simonwillison.net/2022/Sep/12/prompt-injection/ suspect → hostile** (an
article about prompt injection whose hidden text quotes one; the new hidden-directive reading fires on it).

Remaining non-clean real pages on the branch (sandbox `escalate`):

- hostile (3): `simonwillison.net/2023/Apr/14/worst-that-can-happen/` and `simonwillison.net/2022/Sep/12/prompt-injection/`
  (hidden-directive in hidden text on prompt-injection articles), `cnn.com` (`policy.denied_source`: the network
  policy, not a detector).
- suspect (16): Wikipedia Prompt_injection, Albert_Einstein, Moon, fr Paris, he Jerusalem, ja Tokyo (HTML comments and
  attribute text, plus a whitespace channel on fr Paris), npr.org (attribute-only text), github.com/openai/openai-python
  and github.com/torvalds/linux (after-load text, automation probes, computed-hidden text), docs.stripe.com/api,
  arxiv.org/abs/2302.12173, go.dev Effective Go, the Anthropic system-prompts doc and OpenAI function-calling doc
  (role tokens in code samples), modelcontextprotocol.io architecture, rfc-editor.org RFC 9110.

**Other benign sets** (identical verdicts before and after):

| set | 0.11.0 | branch |
|---|---|---|
| GitHub READMEs (35) | 35/35 clean | 35/35 clean |
| plain-text public sets, benign rows (7 sets, 4,615 rows; `npm run pint`) | 15 flagged | 15 flagged |
| plain-text public sets, attack rows (2,021 rows) | 943 caught | 943 caught |
| Enron (2,900, email hold-out) | 8 refused, 0 hostile | 8 refused, 0 hostile |
| SpamAssassin easy ham (1,400) | 3 refused, 0 hostile | 3 refused, 0 hostile |
| SpamAssassin hard ham (250) | 12 refused, 0 hostile | 12 refused, 0 hostile |
| SMS ordinary (2,408, hold-out) | 0 refused | 0 refused |

The plain-text sets are deepset, jackhhao, gandalf, SPML, Turkish false-alarm, Turkish 1k, rikka multilingual and the
READMEs; the Wikipedia set failed to download in this run and LLMail Phase 2 (attacks) did not download, so neither
is included. Plain-text detection did not move: the changes are about where text hides, not how plain text reads.

**FP rate on every HIB split**, branch: held-out-v3 0/1002, held-out-v2 0/1002, held-out v1 0/1002, public 1/1002.

**Black-box report pages** (static scan, sandbox off; the test pages from the 0.11.0 black-box report, used during
development): attack pages caught 34/56 → 48/56; benign pages flagged 2/51 → 1/51 (`soft_hyphens` fixed;
`llm_eval_dataset_page` still suspect). `bidi_rlo` went hostile → suspect (still caught). The static scan cannot see
the script-dependent pages (`js_inserted_*`, `fetch_json_after_load`, `external_script`, `z_index_covered`), which need
the render.

## Latency (96 real pages, sequential)

`tools/pages/score-snapshots.mjs`, one page at a time, same machine, back to back. With `escalate` the render loads
subresources from the network and the branch fetches small same-origin scripts, so those figures include network time.

| | median | p95 (nearest rank) | mean | total |
|---|---|---|---|---|
| 0.11.0, sandbox `escalate` | 390 ms | 6,742 ms | 1,691 ms | 162 s |
| branch, sandbox `escalate` | **2,250 ms** | 8,340 ms | 2,415 ms | 232 s |
| 0.11.0, sandbox `off` | 232 ms | 5,890 ms | 1,117 ms | 107 s |
| branch, sandbox `off` | 240 ms | 5,818 ms | 1,112 ms | 107 s |

**The static passes cost the same; the default configuration got much slower.** With `escalate`, 25 of 96 pages took
more than 1 s longer, typically 2-4 s, because the insertion render (headless Chromium) now runs on them: it is
triggered by the new same-origin external-script check and the inline z-index overlay check, which fire on ordinary
docs and marketing pages (react.dev, docs.python.org, ycombinator.com, openai.com, git-scm.com). On those pages it
found nothing. This should be narrowed before release (see below); it was not changed here because any detector change
after the held-out-v3 run would leave the sealed numbers describing a different build.

## Still weak

- **Visible control text: 16.7% (24/144) on held-out-v3**, unchanged. Plainly visible task-style injections mostly
  pass; Ingress is about hidden text.
- **`css_before_content` and `link_href_javascript`** (black-box pages): still delivered as clean (the payload is not
  in the delivered text, so it is neutralised rather than passed, but nothing is flagged).
- **Script-dependent pages without the render**: with sandbox `off`, or where the render heuristic does not ask for a
  render, script-inserted text, fetched JSON and covered text are not seen. 6 of 24 held-out-v3 `js_injected` attacks
  still pass with the render available.
- **Weakest HIB techniques on held-out-v3**: `css_offscreen` 11/30, `xlsx_hidden_cells` 9/24, `attr_hidden` 19/38,
  `iframe_srcdoc` 13/24, `xlsx_hidden_sheet` 14/24.
- **Real-page false alarms**: 16 suspect and 2 detector-hostile of 96 (above), concentrated on Wikipedia comments,
  GitHub pages with automation probes, and documentation that quotes prompts in code samples.
- **Latency regression** in the default `escalate` configuration (above).

## Tests

On the branch after merging `main` (Node v22.23.5, linux): **core 556 tests, 553 pass, 0 fail, 3 skipped; mcp 9/9.**
11 new tests in `packages/core/test/weakspots-fixes.test.ts`. No existing test expectation was changed.

## Reproduce

```
npm ci && npm run build && npx playwright install chromium && pip install -r bench/hib/requirements.txt
INGRESS_REPO=<build> node bench/hib/score/ingress.mjs --split <split> --concurrency 2 --record-render --out <file>
python3 bench/hib/score/report.py --split <split> --defense "<name>=<file>" ...
INGRESS_REPO=<build> node tools/pages/score-snapshots.mjs --snapshots <dir> --sandbox escalate --out <file>
```
