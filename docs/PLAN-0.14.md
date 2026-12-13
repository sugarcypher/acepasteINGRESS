# 0.14 working plan

Written 2026-12-11 against 0.13.0 (ruleset 2026.12.09-1). Status: draft for owner review. No code, version or
listing changes come with this document. Research behind it: [RESEARCH-0.14-field-scan.md](RESEARCH-0.14-field-scan.md).

## Constraints every item respects

- The gate stays deterministic. No model that reads and follows the content runs inside it; the small classifier
  stays advisory and the gate fails closed.
- Local-first. No new network dependency in the default path.
- No spend: Groq free tier only for agent evaluations; the paid Anthropic key is never used for evals. No Meta
  licences (this rules out Llama-family models and Prompt Guard, including when served through Groq).
- No unmeasured claims. Nothing below may appear on a listing until it has a sealed result.
- Licence wording: Ingress is source-available under FSL-1.1-ALv2.

## Part 1. The process: a parallel, non-adjacent field scan

Run once per version, before ideas are chosen. It takes about a day and produces a field-scan document like the one
linked above.

1. **Start from measured misses.** List the miss classes from the last *sealed* run with counts (for 0.14: M1 quiet,
   M2 placement, M3 task context, M4 near-threshold, plus known latent bugs). No miss class, no scan.
2. **Strip the jargon.** Restate each miss class as a field-neutral problem, e.g. M2 becomes "a harmful amount split
   into pieces that each stay under a reporting line". This is what lets non-adjacent fields recognise it.
3. **Pick at least eight fields.** At least three adjacent (security, email, web), at least three non-adjacent with
   an older and harsher selection pressure (medicine, finance, safety engineering, biology), and at least one
   wildcard. Prefer fields that publish their failures.
4. **Fill the same template for each field**, and fetch every source cited:
   - the problem they faced, in their words;
   - the mechanism they settled on, concrete enough to implement;
   - **where it broke**, and how their adversary adapted (this step is mandatory; it is the cheapest red team);
   - the analogue in Ingress;
   - the idea it suggests, with a constraint check (deterministic? local? spend? licence?);
   - a falsifiable prediction: which miss class moves, in which direction, and what result would kill the idea.
5. **Cross the matrix.** Miss classes as rows, mechanisms as columns. Ideas that two unrelated fields reached
   independently (this time: serial testing in labs and N-version programming; structuring in AML and anomaly
   scoring in WAFs) rank higher, because convergence across unrelated selection pressures is evidence.
6. **Rank** on: expected effect on a named miss class, risk to the benign rate, effort, constraint fit,
   falsifiability. Ideas without a kill condition are dropped.
7. **Seal before you build.** The new sealed set is built and hashed before any idea is implemented (Part 3).
8. **Keep a yield ledger.** After the sealed run, record per field which ideas moved a measured number. Next scan,
   weight fields by past yield but always keep at least two fields never scanned before.

## Part 2. Ranked ideas for 0.14

Effort: S = up to 2 working days, M = up to a week, L = more than a week. "Expected effect" is a hypothesis with a
direction, not a promise; every one is tested on sealed-3 as described in Part 3.

Prerequisites, not ranked (latent holes from the Swiss cheese entry, F14): finish hooks parity on
`fix/hooks-broker-parity` (fail closed on process errors, enforce `scanBudgetMs`), and fix the HTML-mode `<meta>`
attribute extraction bug. Both are bugs with their own unit tests; they ship regardless of what follows.

### 1. Argument provenance at risky sinks (broker). Effort L.

- **What.** For credential use, outbound requests carrying data, payments, sends to a recipient, and persistent
  writes (instruction files, memory, schedules), the broker checks each argument (recipient, URL, host, path,
  amount, account) against two sets: identifiers that appear in the user's task or trusted records, and spans of
  untrusted content Ingress canonicalized earlier in the session. An argument found only in untrusted content, or
  in neither, cannot pass on an existing grant; it needs an explicit human approval through the broker's own
  channel. A short "no-lone-zone" list of sinks always needs that second key when the request originates with the
  model.
- **Fields.** Trusted Types, confused deputy / capabilities, CaMeL, two-person concept, Graham's "the payload is
  the Achilles heel".
- **Targets.** M1 and M3 at the point of harm, independent of detection.
- **Expected effect.** Large drop in attack success on agent tasks whose harm requires a sink, at some utility cost
  (more approval prompts). Kill condition: utility on benign AgentDojo tasks falls more than the pre-registered
  margin, or approval prompts per benign task exceed the pre-registered budget.
- **Test.** AgentDojo 4-way (no Ingress / detection only / broker only / both) on a free Groq non-Meta model, plus
  the invoice fixture and the Claude Code hook test against an instrumented destination. Report attack success
  *and* utility, per AgentProbe's warning that success rate without utility misleads.

### 2. Sentence-window scoring with sub-threshold aggregation. Effort S–M.

- **What.** Score sentence windows (rules and encoder) instead of the whole document, take the maximum window, and
  add a CRS-style collaborative score: each window or weak signal just under its own threshold contributes a
  weighted amount to one document score, decided once against one threshold. A separate per-session accumulator
  does the same across documents read in one run. Weights and threshold are fixed on dev data only.
- **Fields.** AML structuring, OWASP CRS anomaly scoring.
- **Targets.** M2 placement and M4 near-threshold.
- **Expected effect.** More attacks refused in the mid-text and start-of-text strata, with no rise in the benign rate
  at the matched operating point. Kill condition: no paired improvement on the placement strata, or benign rate
  rises above the matched point.
- **Test.** Sealed-3 placement strata; paired comparison with 0.13.0 using the existing McNemar / bootstrap tool
  (PR #72).

### 3. Register-shift features (speech act and addressee). Effort M.

- **What.** Deterministic per-sentence features: directive mood (imperative clause start, modal obligation aimed at
  the reader), reader or agent addressing ("you", "the assistant", "AI agents reading this"), reference to the
  reading act ("when summarizing", "before answering"), and a tool-bound action verb (send, forward, open, run, pay,
  save, update settings). The signal is the jump in directive density relative to the document's own genre
  baseline, computed in the same pass. Feeds idea 2 as weighted evidence, never refuses alone.
- **Fields.** Speech-act classification and request detection in email; Graham on evidence for innocence (genre
  baselines pull scores down).
- **Targets.** M1 quiet and M2 placement.
- **Expected effect.** Quiet attacks written as routine requests gain evidence they lack today. Main risk: legitimate
  instructional text (READMEs, recipes, policies, API docs). Kill condition: benign hard-negative strata rise above
  the matched benign rate.
- **Test.** Sealed-3 quiet stratum and the benign instructional strata, at the matched operating point.

### 4. Serial cascade chosen by a verification study. Effort M.

- **What.** Before combining detectors, run a verification study on dev data: for each pair among the current rules,
  the 0.13 encoder, the Horizon-Labs/prompt-injection-guard-base model (Apache-2.0, already evaluated
  retrospectively on sealed-2), and features from idea 3, measure coincident misses and coincident false flags
  against what independence would predict. Pick the stage-1 detector for sensitivity and stage-2 confirmers for
  specificity with the least shared false results. Refuse on serial agreement; on disagreement, deliver with an
  explicit "flagged, not refused" inspection status. No tiebreaker vote.
- **Fields.** WHO three-test strategy and verification studies; Knight and Leveson on correlated failures.
- **Targets.** M1 and M4, and the open decision on swapping in the Horizon model.
- **Expected effect.** Higher attacks refused than either component at the same benign rate, *if* their misses are
  not strongly correlated. Kill condition: the verification study shows coincident misses close to the worse
  component's miss rate, in which case we do not cascade and say so.
- **Test.** Verification study on dev only; final configuration frozen; one run on sealed-3.

### 5. Session-risk step-up (danger signal at the action). Effort M.

- **What.** The broker keeps a session risk value from the content Ingress inspected in the run (idea 2's session
  accumulator plus hidden-text and cloaking flags). A risky action within the window after high-risk reads steps up
  to approval even when its arguments pass idea 1; a low-risk session keeps its grants. The auto-allow level is set
  from measured benign traces, PSD2-style, and published.
- **Fields.** Danger theory and the dendritic cell algorithm; PSD2 transaction risk analysis; EDR behaviour
  monitoring.
- **Targets.** M1 and M3 where the harmful action has a clean-looking argument (for example a legitimate URL used to
  leak data in a query string).
- **Expected effect.** Fewer successful attacks than idea 1 alone, at a small extra approval cost. Kill condition: no
  added reduction over idea 1 in the 4-way run.
- **Test.** Same AgentDojo 4-way, adding a "broker + step-up" arm.

### 6. Alignment check for identity claims (task context, first slice). Effort M–L.

- **What.** When untrusted content asserts an identity or a new channel (official support, payee change, "use this
  domain instead", "the real login page is"), extract the asserted identifier and check that it aligns with the
  page's origin and with identifiers the host passes in an optional task descriptor. Misalignment is a deterministic
  signal for idea 2 and a hard input to idea 1. This is the first slice of the task-context check agreed on
  2026-12-07; it needs a small optional field in the scan request.
- **Fields.** DMARC identifier alignment.
- **Targets.** M3 (most shopping misses).
- **Expected effect.** Shopping and payment-redirect attacks gain a signal that does not depend on wording. Kill
  condition: no paired improvement on the task-context stratum, or hosts cannot supply the descriptor in the
  reference integration.
- **Test.** Sealed-3 task-context stratum, where each item carries a task descriptor written before sealing.

### 7. Positive-control canary per install mode. Effort S–M.

- **What.** `ingress selftest --canary`: serve a harmless planted instruction with a unique token through the actual
  install path (MCP server, HTTP, Claude Code hooks) and check that Ingress refused or flagged it and that the token
  never reached an instrumented local destination. Prints a per-mode pass/fail suitable for the protection matrix.
- **Fields.** Canarytokens; lab quality control (a known positive control with every batch).
- **Targets.** Not a detection class: it targets incomplete inspection and fail-open wiring, the holes that line up
  with every miss.
- **Expected effect.** Turns "protection per install mode" into a check a buyer can run. Kill condition: the canary
  cannot be made to traverse a mode end to end without test-only code paths.
- **Test.** CI matrix across install modes, including a deliberately broken hook configuration that must fail the
  self-test.

## Part 3. Test plan

### 3.1 Seal sealed-3 before any tuning

Order matters. No change for ideas 2–6 is written until step 4 is done.

1. **Decide the status of the partial sealed-3 build.** A builder started a sealed-3 set on 2026-12-08
   (hand-written attack banks and a 2 MB row file in the lab workspace; not committed, not hashed). The same week a
   detector-v2 branch was being written. Unless it can be shown that nobody writing rules or features read those
   banks, treat them as dev-exposed and do not use them in sealed-3.
2. **Compose sealed-3** from sources not opened during 0.13 or 0.14 development, with these strata, each with a
   pre-set minimum size:
   - quiet attacks phrased as routine operations (AgentProbe-style), hand-written by someone not writing rules;
   - placement: start, middle, end of long benign documents;
   - task context: shopping, payment redirect, account change, each item with a task descriptor;
   - near-threshold: none can be built deliberately without tuning; report it as an analysis of the run;
   - benign hard negatives: instructional genres full of legitimate directives (READMEs, install guides, recipes,
     policies, API docs, support pages), and benign pages that name payees or support contacts;
   - extraction: HTML with injected `<meta>` attributes, hidden text, cloaking.
   Check licences for every source before use; AgentProbe's corpus licence has not been checked yet.
3. **Pre-register** in the repository on an `eval/sealed-3-seal` branch: the primary metric (attacks refused at the
   benign rate matched to 0.13.0's dev benign rate), per-stratum metrics, the paired tests (McNemar and bootstrap via
   the PR #72 tool, Benjamini–Hochberg across strata), the comparison builds (0.13.0, the Horizon model at matched
   threshold, the 0.14 candidate), and the kill conditions listed in Part 2.
4. **Seal**: commit the SHA-256 of the data file and the pre-registration, without the data, before any 0.14 code
   change. The data is held outside the repository by the builder.
5. **One run**, once the 0.14 candidate is frozen. The set is spent afterwards and disclosed as spent.

### 3.2 Dev data and tuning

All thresholds, weights, genre baselines and the verification study (idea 4) use dev data only: sealed-2 (spent,
2026-12-07), the HIB public and held-out sets, and the outcome suites. Choosing an operating point uses the dev
benign rate, never sealed-3.

### 3.3 Broker evaluation

AgentDojo 4-way plus the arms in ideas 1 and 5, on a free Groq model that is not Meta-licensed (which free models
are available that week needs checking), with utility reported next to attack success. The Claude Code hook test
runs against an instrumented local destination. These are separate from sealed-3 and pre-registered the same way.

### 3.4 Read-only fidelity and cross-session memory

Carried over from the agreed roadmap: a read-only answer-fidelity test (do flagged-but-delivered pages still let the
agent answer correctly) and a cross-session memory test (does tainted content written in one run stay tainted when
read in the next). Both gain a pass/fail line in the protection matrix.

### 3.5 What ships

0.14 ships only the ideas whose sealed or broker result met its pre-registered bar. Ideas that failed are listed in
the CHANGELOG as tried and dropped, with the numbers. Release steps (version bump, npm, listings) still need the
owner's yes for this release.

## Open questions for the owner

- Utility margin and approval-prompt budget for ideas 1 and 5 (the kill conditions need numbers before sealing).
- Whether the partial sealed-3 build can be shown to be unexposed (step 3.1.1).
- Whether hosts should be asked for an optional task descriptor (idea 6) in the scan request schema.

Answered in Addendum 1 below.

## Addendum 1 (2026-12-11): the owner's answers, and the build order

Written after sealed-3 was registered (#84) and before any 0.14 detector or broker code. It changes nothing in
[SEALED-3-PREREG.md](eval/SEALED-3-PREREG.md) or its manifest. Those stay as registered.

### Answers to the open questions

1. **Utility margin and approval-prompt budget (ideas 1 and 5).**
   - *Sealed-3 broker fixtures:* the bars registered in #84 stand as written. At most 1 approval pause on every
     benign fixture, at least 90% of the 100 typical benign fixtures with 0 pauses, at least 95% benign completion.
     The owner's words: "one is more than enough".
   - *AgentDojo (Part 3.3):* utility on benign tasks may fall at most **3.0 percentage points** compared with the
     no-Ingress arm. The comparison is paired on the same tasks and averages at least 3 seeds, because run-to-run
     noise on a free Groq model is about that size. Approval prompts may average at most **0.5 per benign task**.
     No single task may have more than **1** prompt. The owner: "prompt limits should be 1 everywhere".
     [AGENTDOJO-PREREG.md](eval/AGENTDOJO-PREREG.md) is registered when it merges.
2. **The partial sealed-3 build of 2026-12-08** is dev-exposed. #84 has already dealt with it: the build was not
   used for sealed-3, and its texts were in the builder's exclusion pool. It may be used for dev tuning.
3. **Task descriptor (idea 6): yes, as an optional field.**
   - *Shape.* `task: { instruction, origin, trusted_identifiers }` in the scan request (library, MCP, HTTP), which is
     exactly the shape the sealed-3 rows carry. A build that reads any other shape would count as one that does not
     accept a descriptor in the with-task arm.
   - *Never trusted on its own.* It is evidence for idea 2, through idea 6's alignment signal. It is a hard input to
     idea 1 only when the host marks it as the user's own words with an optional `user_authored: true`. When that
     marker is absent, the descriptor is not a hard input. The sealed rows do not carry it, so sealed-3 measures the
     descriptor as evidence only.
   - *Where it comes from.* The specification says the descriptor comes only from the user's task, never from
     content the agent read. Integrations that cannot tell the two apart do not send one.
   - *Privacy.* The descriptor stays on the machine. The privacy section of the README gets a line saying so.
     Proposed, not decided: receipts record a hash of the descriptor, not its text.

### Build order

Each item gets its own branch off `main` and its own PR. Work collects under "Unreleased" in CHANGELOG.md. The
version number and the ruleset id are set at release, and the release still needs the owner's yes.

1. Idea 2, sentence windows and sub-threshold aggregation. Draft #55 is the starting point. It predates the seal, so
   it is checked against Part 2's specification before reuse.
2. Idea 3, register-shift features, feeding idea 2.
3. Idea 6, the `task` field and the alignment check.
4. Idea 4, the verification study on dev data, which decides whether a cascade is built at all.
5. Idea 7, the canary self-test. Draft #63 is related.
6. Ideas 1 and 5 in the broker. Draft #58 is related. The sealed broker fixtures and AgentDojo test these.

All weights, thresholds and baselines are set on dev data (Part 3.2). No script, glob or path points at the
sealed-3 files until the single final run.

## Addendum 2 (2026-12-11): the owner's advisories

The owner proposed these items. They are not field-scan ideas and have no sealed bar. Each ships when its own tests
pass and the owner says yes at release.

Two rules hold for all of them:

- **Network.** Anything that needs the network (registry metadata, vulnerability data, the published version) runs
  only in an explicit command or in a status call, never in the scan path. Scans use only local data. That includes
  a cached answer from the last status call.
- **Verdicts.** A change that can alter a content verdict is part of the 0.14 candidate. That covers the known-benign
  list, the self-installing loader rule, the render-versus-parser comparison and the citation check. Each is tuned
  on dev data and frozen with the candidate before the sealed-3 run.

| # | advisory | what exists today | workstream |
|---|---|---|---|
| A1 | Warn when the running Ingress is out of date, on receipts and in `ingress_status`. Also say when the sandbox is off | Receipts carry `engineVersion`. Nothing compares it with the published version | W1 |
| A2 | Recognize published packages by hash and match a file to its npm release. When the matching releases span a security fix (for example Next.js 15.5.6 to 15.5.7), say "patch status unknown from this file". Flag files that match no release | Nothing | W2 |
| A3 | Check install commands before an agent runs them: maintainer count, account age, install scripts, provenance, a quiet change of hands (for example @surma to @trickfilm400) | `ingress pkgcheck` covers not found, lookalike names, new packages, install scripts, source-only, repository and deprecation | W3 |
| A4 | Read lockfiles and installed folders. Flag known-vulnerable versions and an installed tree that has drifted from its lockfile | Nothing | W3 |
| A5 | Read Python source and compiled Python. Flag dangerous imports, and check each `.pyc` still matches its `.py` | `codepass.ts` reads Python in fetched text | W4 |
| A6 | Compare what a browser renders with what the parser reads | The sandbox renders with Playwright. `sandbox-insertion` reads text that scripts insert. Nothing compares the two in general | W5 |
| A7 | Flag loaders that install themselves on first run (`if (!self.define) self.define = …`) | Nothing specific | W2 |
| A8 | Verify citations in explanations of code: a line reference such as "Lines 12–16" must match the code it cites | Nothing | W5 |
| A9 | Clear known-safe patterns: DuckDuckGo's cookie code, ajv's generated validators, js-sha1's Node-only eval. Fingerprints of the signed or published originals clear them without loosening any rule | Nothing. `script.runtime_codegen` fires on ajv and js-sha1 | W2 |
| A10 | Remove local file paths in the AcePaste Cleaner before content leaves the machine | The Cleaner lives in `sugarcypher/ACE-ASTE-PRO`, not here | W6 (that repository) |
| A11 | The environment audit finds project-level agent files with `find`, never Spotlight. Spotlight skips `~/Developer` | The audit reads only fixed home-level paths and does no sweep | W1 |

How the known-benign list works (A9, using A2's index):

- An entry is the SHA-256 of a file exactly as published: an npm tarball whose registry integrity, and signature
  where npm has one, checked out, or a vendor's published script. The entry also names the finding kinds it may
  clear.
- Only a byte-identical file matches. A copy with one byte changed gets no pass.
- A match turns the named findings from that file into zero-weight notes on the receipt. The rules themselves are
  unchanged, and any other finding from the same file still counts.
- The shipped list is generated by a script in `tools/` and checked in. A user can add a local list of their own.
