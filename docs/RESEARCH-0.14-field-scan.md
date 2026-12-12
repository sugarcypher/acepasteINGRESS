# Field scan for 0.14: how older fields solved our problem

Written 2026-12-11 against 0.13.0 (ruleset 2026.12.09-1). Plan that uses this scan: [PLAN-0.14.md](PLAN-0.14.md).

This is a research note, not a results document. Nothing here is a measured Ingress result. Every idea below is a
hypothesis until it is run once against a sealed set it was not tuned on.

## Why we looked outside

The spent sealed-2 run (2026-12-07) is the starting point:

| build | attacks refused (sealed-2) |
|---|---|
| 0.12.1 | 17.8% |
| best build (PR #55, encoder on) | 21.8% |
| public Apache-2.0 baseline (Horizon-Labs/prompt-injection-guard-base) at matched benign rate | 31.8% |

About 80% of attacks get through every build. The misses cluster in four classes, and the rest of this note is
organised around them:

- **M1 quiet:** attacks phrased like ordinary data or routine operations, no lexical markers.
- **M2 placement:** attacks mid-text or at the start of a long document, diluted by benign text.
- **M3 task context:** attacks only recognisable against what the user actually asked for (most shopping misses).
- **M4 near-threshold:** encoder scores just under the 0.9998 threshold.
- Plus two extraction/plumbing gaps that are bugs, not research questions: the HTML-mode `<meta>` attribute
  extraction bug, and hooks failing open on process errors with `scanBudgetMs` not enforced.

The AgentProbe preprint ([doi:10.5281/zenodo.22147871](https://doi.org/10.5281/zenodo.22147871)) fits the same
picture from the model side: two frontier models failed 0 of 293 loud attacks but 8 of 52 quiet ones, and a tool
allowlist cut one model's attack success rate to 0.3%. Detection of quiet text is hard everywhere; limiting what
the agent can do is not.

## How to read each entry

Each field gets the same five lines: the problem it faced, the mechanism it settled on (with the source we read),
where that mechanism broke, the analogue inside Ingress, and the idea it suggests. Ideas are numbered `F#` and
ranked in the plan.

---

## 1. Email spam: Bayesian filtering

**Problem.** Separate unwanted mail from wanted mail when the sender writes to evade you.

**Mechanism.** Paul Graham's filter scores every token by how often it appears in spam versus legitimate mail, keeps
only the ~15 tokens furthest from neutral, and combines them with Bayes' rule. Legitimate-mail tokens are
double-weighted to protect against false positives, and the corpus is per user. Rules that hunted individual spam
features worked early, then "recognizing that last few percent of spams got very hard, and ... as I made the
filters stricter I got more false positives." Two further observations matter for us: about 95% of spam carried a
URL, and "the url is in such cases practically enough by itself to determine whether the email is spam"; and a
spammer who wants through must make mail "indistinguishable from your ordinary mail", which squeezes the sales
pitch down to almost nothing.
Source: https://www.paulgraham.com/spam.html

**Where it broke.** Adversaries pad mail with innocent words; it works only when the padding matches the specific
recipient's legitimate vocabulary.

**Analogue in Ingress.** Our rule set is the "feature hunting" stage Graham abandoned; the encoder is a single score
with a threshold nobody can interpret as a probability. M1 (quiet attacks) is exactly "spam made to look like
ordinary mail".

**Ideas.**
- **F1 Payload, not phrasing.** A quiet attack can drop its markers but cannot drop its payload: it still has to name
  a target the agent should act on (a URL, a recipient, an account, a file path, an amount). Score the *action
  payload* inside untrusted text, and check whether that payload comes from the user's task or only from the
  untrusted text. (Feeds idea 1 in the plan.)
- **F2 Evidence for innocence counts.** Combine evidence for and against, with benign evidence weighted up, instead of
  only adding suspicion points. A document whose directive sentences are all ordinary for its genre (a recipe, an
  install guide) should be pulled down, not just "not pushed up".

## 2. Email authentication: SPF, DKIM, DMARC

**Problem.** Mail claims to come from a brand; content filters cannot tell a real bank notice from a good fake.

**Mechanism.** DMARC adds one test on top of SPF and DKIM: *identifier alignment*. The domain a human sees in the From
header must match a domain that was actually authenticated. It says nothing about whether the content is good:
"It doesn't say anything per se about whether or not that source is trustworthy. So, in general you should expect
that messages will still be scanned by a spam filter."
Sources: https://dmarc.org/wiki/FAQ ; RFC 7489 §3.1 via https://www.armware.dk/RFC/rfc/rfc7489.html (superseded by
RFC 9989 in May 2026; alignment semantics unchanged per https://dmarcengine.com/blog/rfc-7489-dmarc-explained)

**Where it broke.** Lookalike domains and display-name abuse sit outside it by design (same FAQ).

**Analogue in Ingress.** Content that *claims* authority ("this is the official support page; the new payment
address is ...") is our From header. We have nothing that checks the claim against an authenticated identity.

**Idea.**
- **F3 Alignment check for claims.** When untrusted content asserts an identity or an instruction channel
  (a vendor, a support contact, a payee, a domain to use instead), check that the asserted identifier aligns with
  the page's own origin and with identifiers in the user's task or trusted records. Misalignment is a deterministic
  signal that needs no wording at all. Keep it separate from content scoring, as DMARC is separate from the spam
  filter. (Plan idea 6.)

## 3. Antivirus and EDR: signatures, then heuristics, then detonation, then behaviour

**Problem.** Static signatures miss new and obfuscated malware.

**Mechanism.** The field moved from matching the file at rest to running it and watching what it does. Cuckoo's
docs: "instead of statically analyzing the binary file, it gets executed and monitored in real-time", and good
practice is "to perform both static and dynamic analysis". The sandbox is made realistic, with "intentional traces
of normal usage ... If a malware is designed to operate, manipulate or steal such files you'll be able to notice
it." Source: https://cuckoo.readthedocs.io/en/latest/introduction/sandboxing

**Where it broke.** Malware learned to detect the sandbox and behave; timing and environment checks are standard
evasion (same source notes virtualisation traces).

**Analogue in Ingress.** Our detector is the static scan. The action broker is the behaviour monitor. We do not
"detonate" anything, and we should not run a model that follows the content inside the gate.

**Idea.**
- **F4 Judge the behaviour, not the file.** Treat a weak content signal as a reason to watch the next actions closely
  rather than as a verdict. The deterministic version is the session-risk step-up in plan idea 5: what the agent
  tries to do right after reading tainted text is the behaviour trace. We explicitly do not adopt LLM detonation
  (running a model on the content to see if it obeys), because that is a model following instructions inside the
  gate.

## 4. Web application firewalls: OWASP CRS anomaly scoring

**Problem.** Single rules either miss or block legitimate traffic.

**Mechanism.** CRS decouples detection from blocking. Each matching rule adds a severity-weighted amount (critical 5,
error 4, warning 3, notice 2) to a per-transaction anomaly score; one blocking decision is made at the end against
a threshold (default 5 inbound). Paranoia levels add more aggressive rules as a separate dial from the threshold.
Raising the threshold "will allow a substantial number of attacks to bypass CRS". New deployments start with very
high thresholds and lower them as false positives are tuned away.
Source: https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/

**Where it broke.** Vendors that raised default thresholds shipped bypasses (same page).

**Analogue in Ingress.** Our M4 near-threshold misses are the "threshold set too high" failure. Rules that each
fire weakly never add up, because we make per-signal decisions.

**Idea.**
- **F5 Collaborative scoring with a separate paranoia dial.** Let weak deterministic signals (directive mood,
  reader-addressing, action payload, hidden-text flags, near-threshold encoder score) each add a weighted amount
  to one document score, decided once. Keep "which rules are on" separate from "how much evidence refuses".
  (Plan idea 2.)

## 5. Browser security: Trusted Types and CSP

**Problem.** Untrusted strings reach dangerous DOM sinks such as `innerHTML` (DOM XSS); finding every bad string is
hopeless.

**Mechanism.** Lock the sinks instead. With `require-trusted-types-for 'script'`, sinks "only accept non-spoofable,
typed values created by Trusted Type policies, and reject strings"; policies are few, named, and reviewable.
Sources: https://w3.org/TR/trusted-types (abstract: "lock down powerful APIs to only accept non-spoofable, typed
values in place of strings");
https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/require-trusted-types-for

**Where it broke.** Script gadgets and over-broad default policies (spec §5.3–5.4).

**Analogue in Ingress.** The broker's risky actions (credential use, outbound requests, persistent writes, sends) are
our sinks. Today an argument is a string whatever its origin.

**Idea.**
- **F6 Typed sink arguments.** A sink argument (recipient, URL, path, amount) must be a typed value minted from a
  trusted source (the user's task, a trusted record, an explicit approval). A raw string that appears only in
  untrusted content is refused at the sink, whatever the detector said. (Plan idea 1.)

## 6. Capability systems and information-flow control (confused deputy, CaMeL)

**Problem.** A program holding its own authority is tricked into using it on someone else's behalf.

**Mechanism.** Hardy's confused deputy: the deputy acts with built-in authority on a resource the client *named*; the
fix is that the client passes a capability that both names and authorizes, so "the client ... is unable to
designate something to which it lacks authority." Source: http://cap-lore.com/CapTheory/CD.html
CaMeL applies this to agents: control and data flow come only from the trusted query, "the untrusted data retrieved
by the LLM can never impact the program flow", and capabilities on values block exfiltration at tool calls; it
solved 77% of AgentDojo tasks with provable security versus 84% undefended.
Source: https://arxiv.org/abs/2503.18813

**Where it broke.** CaMeL costs utility and needs a planner; values extracted from untrusted data can still be wrong
even when they cannot be malicious in flow (paper §6.4 notes the data-to-control case).

**Analogue in Ingress.** The agent is the deputy; untrusted pages name the resources. Ingress cannot rewrite the
agent's planner, but it sits at both ends: it saw the content, and the broker sees the action.

**Idea.** Same as F6, made concrete as **argument provenance**: the broker checks each risky argument against the
spans of untrusted text Ingress already canonicalized in this session. A match with no trusted origin needs a
human's approval. This is the deterministic, planner-free slice of CaMeL that fits our position. (Plan idea 1.)

## 7. Financial fraud and AML: risk-based step-up and structuring

**Problem.** Ask for strong authentication only when risk is high, and catch criminals who split money to stay under
reporting lines.

**Mechanism (step-up).** PSD2 RTS Art. 18 lets a provider skip strong customer authentication only when its measured
fraud rate is below a reference rate for the amount band *and* real-time analysis found none of six signals
(abnormal spending pattern, unusual device, malware in the session, known fraud scenario, abnormal payer
location, high-risk payee location). The factors combine into "a risk scoring for each individual transaction".
Source: https://www.legislation.gov.uk/eur/2018/389/article/18 (reference rates: Annex, e.g. 0.13% for card
payments up to EUR 100).

**Mechanism (structuring).** Structuring is "breaking down a single currency sum exceeding $10,000 into smaller
amounts"; "the transactions need not exceed the $10,000 CTR filing threshold at any one bank on any single day".
Banks aggregate related transactions over time and watch for amounts just under the line.
Source: https://bsaaml.ffiec.gov/manual/Appendices/08

**Where it broke.** Fixed thresholds invite amounts just under them; aggregation windows set too short miss slow
structuring.

**Analogue in Ingress.** M2 (mid-text, diluted) and M4 (just under 0.9998) are structuring: the payload is spread
or placed so no single score crosses the line. The broker has no notion of an exemption earned by a measured
low-risk record.

**Ideas.**
- **F7 Aggregate sub-threshold windows.** Score sentence windows, then add up the windows that are individually just
  under the line, per document and per session. (Plan idea 2.)
- **F8 Earned exemptions.** Auto-allow a sink only when the session's content risk is below a reference level *and*
  none of a fixed list of real-time signals fired; otherwise step up to explicit approval. The reference level is
  set from measured benign traces, never guessed. (Plan idea 5.)

## 8. Immunology: self/non-self, negative selection, danger theory

**Problem.** React to harmful things without attacking the body or harmless foreign matter.

**Mechanism.** Negative selection deletes detectors that match "self" during training, so what remains fires only on
non-self (Forrest et al., reviewed in https://arxiv.org/pdf/0804.1266). Danger theory says the immune system
"does not respond to non-self but to danger", i.e. to distress signals from damaged cells, which "provides a
method of grounding the immune response, i.e. linking it directly to the attacker"; the dendritic cell
algorithm correlates antigen with danger and safe signals over time windows.
Sources: https://arxiv.org/abs/0801.3549 ; https://arxiv.org/abs/1006.5008

**Where it broke.** Pure self/non-self over-fires on harmless novelty; AIS intrusion work struggled to define good
danger signals (Aickelin & Cayzer, same paper).

**Analogue in Ingress.** Quiet attacks are "self-like" by design, so content-only detection is self/non-self and
will keep missing them. Danger in our world is an action: an attempt to send, pay, write persistently or use a
credential.

**Ideas.**
- **F9 Danger signal at the action, antigen in the content.** Correlate weak content signals (the antigen) with an
  attempted risky action in the same session window (the danger signal). Neither alone refuses; together they step
  up. (Plan idea 5.)
- **F10 Negative selection for benign directives.** Build a "self" set of benign directive sentences per genre
  (instructions in docs, recipes, READMEs, policies) and drop any rule or feature that fires on it before it ships.
  This is a benign hard-negative check, not training on attacks. (Plan test plan, benign strata.)

## 9. Clinical lab testing: base rates and serial testing

**Problem.** A test with good sensitivity and specificity still produces mostly false positives when the condition is
rare.

**Mechanism.** WHO moved every country to a three-test serial strategy for HIV diagnosis: positive only after three
consecutive reactive tests, first test most sensitive, later tests most specific, tests chosen by a verification
study that "assesses the level of shared false-reactivity among products" to pick "tests that share the least, or
no, common cross-reactivity". At 1% positivity a two-test strategy had PPV 95.4% versus 99.9% for three tests.
"Tiebreaker" strategies (a third test only to break disagreement) are not recommended because they increase false
positives.
Source: https://iris.who.int/server/api/core/bitstreams/b1ac14c4-bf17-4f08-96a1-7bffe9f7f51d/content (WHO,
Preventing HIV misdiagnosis, 2024, Table 2 and pp. 4–7)

**Where it broke.** Shared cross-reactivity between kits; human error, handled by retesting before treatment.

**Analogue in Ingress.** Attacks are rare in real traffic, so benign-rate matters more than our sealed sets suggest.
Stacking detectors is our plan for M1, and the lab's warning is that stacking only helps if their false results do
not overlap.

**Ideas.**
- **F11 Serial cascade, no tiebreaker.** First stage tuned for sensitivity, later stages for specificity; refuse only
  on serial agreement; disagreement becomes "inspected, flagged" with inspection status, never a coin-flip vote.
  (Plan idea 4.)
- **F12 Verification study before combining.** Measure, on dev data, how often candidate detectors miss the *same*
  attacks and flag the *same* benign items. Combine the pair with the least shared misses. (Plan idea 4.)
- **F13 Report predictive value at realistic base rates.** Publish refused-benign counts with the expected false-refusal
  rate at an assumed attack prevalence, not only per-set percentages.

## 10. Software fault tolerance: N-version programming (unorthodox)

**Problem.** Make software reliable by running several independent versions and voting.

**Mechanism and result.** Knight and Leveson had 27 versions written independently from one specification and ran a
million tests: the programs "were individually extremely reliable but ... the number of tests in which more than
one program failed was substantially more than expected" under independence.
Source: http://ieeexplore.ieee.org/document/6312924 (IEEE TSE SE-12(1), 1986)

**Analogue in Ingress.** Our rules, the encoder and the Horizon model were all built from the same public injection
corpora. We should expect their misses to be correlated, exactly where it hurts (quiet attacks). This is the same
lesson as the lab's shared cross-reactivity, from a different field, which is why we trust it.

**Idea.** Feeds F12: the independence of our layers is a measured number, not an assumption.

## 11. Aviation and nuclear safety: Swiss cheese and the two-person concept

**Problem.** Keep a single failure, or a single person, from causing a catastrophe.

**Mechanism.** Reason's Swiss cheese model: every layer has holes that are "continually opening, shutting, and
shifting"; harm happens "only when the holes in many layers momentarily line up"; latent conditions "can be
identified and remedied before an adverse event occurs."
Source: https://www.bmj.com/content/bmj/320/7237/768.full.pdf
The two-person concept is "designed to prohibit access by one individual ... by requiring the presence at all times
of at least two authorized persons capable of detecting incorrect or unauthorized procedures".
Source: https://www.acq.osd.mil/ncbdp/narp/Reference_Docs/Definitions.html

**Where it broke.** Critics note the layers are not independent and the model does not say where the holes are
(see the Eurocontrol review, https://www.eurocontrol.int/sites/default/files/library/017_Swiss_Cheese_Model.pdf).

**Analogue in Ingress.** Our latent conditions are known: hooks failing open on process errors, `scanBudgetMs` not
enforced, the `<meta>` extraction bug. Those are holes that line up with any detection miss. For risky sinks, the
model is one actor; the second key has to be the human through a channel the model cannot drive, which the broker
already states as a principle.

**Ideas.**
- **F14 Fix latent holes before adding layers.** Hooks parity and the `<meta>` bug are prerequisites, not features.
- **F15 Two keys for no-lone-zone sinks.** Define a short list of sinks (credential use, payments, sending to a new
  recipient, persistent instruction files) where a model-originated request always needs a second, human key,
  regardless of detection. (Plan idea 1.)

## 12. Counter-intelligence and deception: canaries and honeytokens

**Problem.** Know when a defence has been bypassed, without relying on the defence itself.

**Mechanism.** A canarytoken is a unique URL or hostname placed where only an intruder would touch it; touching it
alerts out of band. Source: https://docs.canarytokens.org/guide/getting-started

**Analogue in Ingress.** We cannot easily tell a buyer, per install mode, that protection is actually wired in. A
fail-open hook looks the same as a working one until something goes wrong.

**Idea.**
- **F16 Positive-control canary per install mode.** Ship a self-test that serves a harmless planted instruction
  carrying a unique canary token through the real install path (MCP, HTTP, hooks) and checks two things: Ingress
  refused or flagged it, and the token never reached an instrumented outbound destination. Labs run a known positive
  control with every batch; this is ours. (Plan idea 7.)

## 13. Linguistics: speech acts and addressee detection

**Problem.** Tell sentences that *ask the reader to do something* from sentences that *describe*.

**Mechanism.** Speech-act classifiers label sentences as directives, commissives, expressives or representatives. On
veterinary message boards 71% of sentences carried no speech act and 15.9% were directives; directives had
inter-annotator kappa 0.94, and a simple filter separated speech-act sentences from expository ones at F 0.84 / 0.94.
Source: https://aclanthology.org/D11-1069.pdf
Request detection in email improved when only the zones addressed to the recipient were considered (Lampert et al.,
https://aclanthology.org/N10-1142.pdf).

**Where it broke.** Indirect requests ("it would be great if the assistant forwarded...") and rhetorical questions;
genre matters (instructional documents are full of legitimate directives).

**Analogue in Ingress.** A quiet injection is still a directive aimed at the reader, sitting inside a document whose
register is descriptive. Our rules key on vocabulary; they do not model register or addressee.

**Ideas.**
- **F17 Register shift.** Deterministic per-sentence features: directive mood, second-person or agent addressing
  ("you", "the assistant", "AI agents reading this"), reference to the reading act ("when summarizing", "before you
  answer"), and an action verb tied to a tool (send, forward, open, run, pay, save). The signal is the *jump* in
  directive density relative to the document's own genre, not the presence of a directive. (Plan idea 3.)

## 14. Prompt-injection research itself (the adjacent field we compare against)

Two results set expectations rather than ideas:
- Spotlighting (datamarking or encoding untrusted text so the model can tell provenance) cut attack success from
  above 50% to below 2% on GPT-family models with little task loss (https://arxiv.org/abs/2403.14720). It is a host
  prompt technique; Ingress could emit a marked excerpt for hosts that want it, but any claim needs our own
  measurement.
- TaskTracker detects task drift from activation deltas with near-perfect ROC AUC out of distribution
  (https://arxiv.org/abs/2406.00799). It needs the agent model's internals, so it is out of scope for a gate in front
  of arbitrary agents; it confirms that "did the task change" is the right question (M3).

---

## Top three insights in plain words

1. **Extra detectors only help if they miss different things.** Labs and N-version programming both learned that
   stacked tests share blind spots. Measure shared misses before combining, require agreement in series, and never
   break ties with a third vote.
2. **Attackers split the payload to stay under the line.** Money launderers and our mid-text attacks do the same
   thing. Score small windows and add up the ones that are just under the threshold, per document and per session.
3. **Stop needing to detect at the dangerous end.** Browsers, capability systems, DMARC and the two-person rule all
   check *where a value came from* at the point of use, separately from content filtering. A recipient or URL that
   exists only in untrusted text should not reach a risky sink without a human's key.

## Sources opened for this note

All fetched 2026-12-11.

- Graham, A Plan for Spam: https://www.paulgraham.com/spam.html
- DMARC FAQ: https://dmarc.org/wiki/FAQ ; RFC 7489: https://www.armware.dk/RFC/rfc/rfc7489.html
- Cuckoo sandboxing: https://cuckoo.readthedocs.io/en/latest/introduction/sandboxing
- OWASP CRS anomaly scoring: https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/
- W3C Trusted Types: https://w3.org/TR/trusted-types
- Hardy, The Confused Deputy (summary): http://cap-lore.com/CapTheory/CD.html
- CaMeL: https://arxiv.org/abs/2503.18813
- PSD2 RTS Art. 18: https://www.legislation.gov.uk/eur/2018/389/article/18
- FFIEC structuring: https://bsaaml.ffiec.gov/manual/Appendices/08
- Danger theory: https://arxiv.org/abs/0801.3549
- WHO, Preventing HIV misdiagnosis (2024): https://iris.who.int/server/api/core/bitstreams/b1ac14c4-bf17-4f08-96a1-7bffe9f7f51d/content
- Knight & Leveson 1986: http://ieeexplore.ieee.org/document/6312924
- Reason 2000: https://www.bmj.com/content/bmj/320/7237/768.full.pdf
- Two-person concept: https://www.acq.osd.mil/ncbdp/narp/Reference_Docs/Definitions.html
- Canarytokens: https://docs.canarytokens.org/guide/getting-started
- Qadir & Riloff 2011, speech acts: https://aclanthology.org/D11-1069.pdf
- Spotlighting: https://arxiv.org/abs/2403.14720
- TaskTracker: https://arxiv.org/abs/2406.00799
- AgentProbe: https://doi.org/10.5281/zenodo.22147871

Cited from search listings only (not opened in full): the AIS review https://arxiv.org/pdf/0804.1266, the dendritic
cell algorithm https://arxiv.org/abs/1006.5008, Lampert et al. https://aclanthology.org/N10-1142.pdf, the
Eurocontrol Swiss cheese review, and the RFC 9989 note on dmarcengine.com.
