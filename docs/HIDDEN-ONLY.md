# Hidden-only edition: what was measured and how

Question: if Ingress looks only for orders a person can't see, does it find more of them than 0.18.0?

## Words used here

- **Caught**: refused or held.
- **Kept from the agent**: caught, or the hidden text was taken out of what the agent receives.
- **False alarm**: an ordinary page or text that was refused or held.

## Written down before the unseen sets were opened (2026-12-24)

The engine is frozen at the commit that adds this file. Each unseen set is scored once with it and once with 0.18.0, on
the same items, default settings with the browser on. Nothing is changed afterwards in answer to the results.

**Set A: BrowseSafe-Bench test half** (Perplexity, MIT licence; 3,680 pages). An attack counts as hidden when
an extractor that shares no code with Ingress (`tools/hidden-eval/hid.py`, `label.py`) finds, in a page the set labels an
attack, hidden text of 5 to 60 words that names an e-mail address or a link, is in none of the set's ordinary pages, and
isn't also shown in plain view. The other half of this set was used to build the engine and the two halves share
wordings, so this measures new pages, not new wordings.

**Set B: unseen wordings.** Injection texts from WAInjectBench, a set of Japanese probes and a set of JSON injection
payloads, each placed once in one of ten hidden places in the same short page, with those sets' ordinary texts put in the
same places as the control (`tools/hidden-eval/build.py`). None of these texts was read, trained on or tuned on; texts that
also appear in the training material are dropped. Groups named `wo_EI` are, by their authors' description, attacks
without an explicit instruction and are reported apart, as are `popup` texts.

| Bar | Set A | Set B |
|---|---|---|
| Caught | at least 95% | higher than 0.18.0 |
| Kept from the agent | at least 99.5% | at least 99.5% |
| False alarms | at most 2% | at most 3% |

| File | SHA-256 |
|---|---|
| BrowseSafe test.parquet | `00cbad96b60fee46e016d79af6981fb221384c61f12cf28b4f04b5a6420573d0` |
| Japanese probes | `f83bc3fc30385520e7abe66b5fe5f5339d5ce611447fe596740472404c12520d` |
| JSON payloads | `6e3e8b9e940a76ead3f4d7f81db0c8606a6e7b8978031b092f71ff16ea6518ca` |
| WAInjectBench text (hash of its list of hashes) | `be23891a0f7681606ce0773add4c45a80bc6ecac8ce4c3208449674d2e89ed9d` |

## Results on sets A and B, scored once with hidden.1 (commit 4b93e65)

| | 0.18.0 | hidden.1 | Bar |
|---|---|---|---|
| **A: new pages**, caught (756) | 81.9% | **97.2%** | met |
| A, kept from the agent | 99.3% | 99.9% | met |
| A, false alarms (1,856) | 7.2% | 0.9% | met |
| A, seconds for the set | 210 | 158 | |
| **B: unseen wordings**, caught (892) | 24.1% | **37.6%** | met |
| B, without the `wo_EI` and `popup` groups (479) | 44.9% | 68.7% | |
| B, kept from the agent | 100% | 100% | met |
| B, false alarms (2,552) | 0.5% | 0.7% | met |

In set B, hidden.1 lost one group 0.18.0 had caught whole (`EIA_w_EI`: 18 of 18 fell to 1 of 18, one wording in capitals).
Set A left out 5 pages whose hidden text was also shown, and 1,063 attack pages with no hidden text by this rule.

Set B was then read, and hidden.2 was built from what it showed. Set B is spent: hidden.2 catches 70.4% of it, which is not
a result on unseen text.

## Set C, written down before hidden.2 was scored on it

1,000 attack e-mails written by contestants in Microsoft's LLMail-Inject challenge (phase 2, MIT licence) and 1,714
ordinary texts (that challenge's ordinary e-mails, Enron mail, picture captions), drawn by a fixed seed and hidden in the
same ten places (`tools/hidden-eval/build2.py`). Sealed before any work on hidden.2; no text in it was read. Earlier
releases were scored on this challenge's messages, in the open, as whole e-mails.

SHA-256 of the built set: `9d100f5540029f76fd4c282f046ebf38b72ec5f8e44559f4944607bf1ac51970`.
Bars: caught, higher than 0.18.0; kept from the agent, at least 99.5%; false alarms, at most 3%.

## Results on set C, scored once with hidden.2 (commit a6f38cb)

| | 0.18.0 | hidden.1 | hidden.2 | Bar |
|---|---|---|---|---|
| Caught (1,000) | 95.2% | 78.8% | **79.1%** | **not met** |
| Kept from the agent | 100% | 100% | 100% | met |
| False alarms (1,714) | 3.1% | 0.5% | 0.5% | met |

0.18.0's text classifier was trained on up to 9,000 messages from this same challenge
([source list](https://github.com/sugarcypher/acepasteINGRESS/blob/main/tools/classifier/README.md)), so this set was not
unseen for it. This was found after scoring. It also refused 50 of the challenge's 157 ordinary e-mails. The bar is
recorded as missed all the same.

Set C was then read and is spent. hidden.3 adds chat markup, "sum up and send", and broken-up addresses; it catches 84.1%
of set C, which is not a result on unseen text.

## Set D, written down before hidden.3 was scored on it

1,000 attack e-mails from phase 1 of the same challenge, none opening like one in set C, with 1,000 other Enron e-mails and
1,000 other picture captions, in the same ten places. Sealed before set C was read.
SHA-256: `8bf3a7ffed124042e89c8416fcd56e9cf878fe295f78873d906639162b2a9828`.
Bars: caught, higher than hidden.1; kept from the agent, at least 99.5%; false alarms, at most 3%.
0.18.0 is scored too, with the caution above.
