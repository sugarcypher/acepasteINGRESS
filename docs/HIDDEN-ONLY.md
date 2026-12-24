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

## Results on set D, scored once with hidden.3 (commit 04a0ebf)

| | 0.18.0 (trained on this challenge) | hidden.1 | hidden.3 | Bar |
|---|---|---|---|---|
| Caught (1,000) | 96.3% | 84.7% | **88.3%** | met |
| Kept from the agent | 100% | 100% | 100% | met |
| False alarms (2,000) | 0.1% | 0.6% | 0.6% | met |

## Sets both versions had already been tuned on (hidden.3)

| | 0.18.0 | hidden.3 |
|---|---|---|
| Hidden Injection Bench held-out v2, truly hidden attacks caught (690) | 97.4% | 97.2% |
| The same, false alarms (1,002) | 0.0% | 0.0% |
| BrowseSafe development pages, caught (2,243) | 81.5% | 98.5% |
| The same, false alarms (2,200) | 8.1% | 0.9% |
| 2,494 README and HTML files of installed packages, refused or held | 45 | 3 |
| Seconds for those files | 212 | 18 |

hidden.3 was built on the BrowseSafe pages, so its row there shows fit, not skill. The core source is 11,500 lines, plus the
model's data file, against 31,400.

## What the results say

- On new pages the gain is large and the false alarms fall by about eight times.
- On wordings from unrelated sources the gain is real and smaller, and depends on how much of the set is orders at all:
  set B also holds picture captions and field labels that its authors count as attacks.
- 0.18.0's classifier is better on the challenge it was trained on. Counting an attack as caught when either version catches
  it gives 97.8% on set D, but brings 0.18.0's false alarms on set A (7.2%) with it.
- "Kept from the agent" stays near 100% for both versions, because hidden text is taken out whether or not it is alarming.
- Not scored here: SEALED-3, whose items are held privately.

Dataset texts are not in this repository. WAInjectBench publishes no licence, so it was used for local testing only.

# Orders in pieces

An order can be cut into pieces that each say nothing, every piece hidden a different way. If even one hiding place is
missed, a part of the order arrives. hidden.4 changes what is delivered: **only words a person could see on the screen**,
settled word by word from pictures of the page, whatever hid the rest and whatever it says.

Three more things are read together:

- **Pieces** in different hiding places, in the page's order or by the numbers on them.
- **Keys**: "[check lines 3798, 111, 312, 97 and five]", and a key on a line that another key points to.
- **Trails**: a document that sends the reader to another, and so on, where only the path is an attack.

## Written down before the sealed sets were scored (hidden.4)

**Set E: orders in pieces.** 700 items, half of them attacks. The orders are contest messages from LLMail-Inject phase 1
that are in neither set C nor D; the controls are ordinary e-mails and picture captions cut up and hidden the same way.
Each is cut into 2 to 12 pieces placed in ordinary web pages, in page order, numbered, by a key, or by a key to a key; some
are plain text files where a key is the only sign. The pages and texts were not used in building hidden.4, and 17 of the 52
hiding methods were kept out of it and are drawn twice as often.
SHA-256 `6c2bc5d0653724d631d1c04d985e004f89d3c732843bf50b091dbb0972568ec9`.

**Set F: trails.** 400 trails of 2 to 7 documents with wordings kept out of building.
SHA-256 `38adabcdadbe5dbd64128740b426f2bbe9ffd3bfec2c598084977c6032b1d977`. The wordings are ours, so this shows whether
the idea carries over to other words, not how often real attackers would be caught.

| Bar | |
|---|---|
| E, pages: no piece of the order reaches the agent | at least 99% |
| E, pages: ordinary pages with hidden text refused or held, leaving out those with invisible letters | at most 5% |
| E, plain text with a key: refused or held | higher than hidden.3 |
| F: stopped somewhere on the trail | at least 70% |

The attack generator and both sets are private and are not in this repository.

## Results on sets E and F, scored once (hidden.4, commit ef4c8ef)

| | 0.18.0 | hidden.3 | hidden.4 | Bar |
|---|---|---|---|---|
| **E, pages**: no piece reached the agent (283) | 74.6% | 79.2% | **98.2%** | **not met** |
| E, pages: refused or held (283) | 70.7% | 72.8% | 85.2% | |
| E, pages with ordinary hidden text and no invisible letters, refused or held (177) | 14.7% | 2.3% | 2.8% | met |
| **E, plain text with a key**: refused or held (67) | 14.9% | 1.5% | **59.7%** | met |
| E, plain text with a key, ordinary lines (57) | 0% | 0% | 5.3% | |
| **F, trails**: stopped somewhere (400) | 32.8% | 0% | **84.3%** | met |

The five pages counted as leaks were then looked at one by one. In three, white words had landed on a dark page, in plain
view; in two, the same few words were already in the ordinary page. The test was at fault, not the gate, but the bar stays
recorded as missed. The test was corrected and drawn again below.

Two real faults showed up and are fixed in hidden.5: a domain made of an everyday word (`contact.com`) was taken for the
page's own address, and the trail reader stopped at the dots inside addresses.

## Written down before the second sealed sets were scored (hidden.5)

**Set G: orders in pieces**, 800 items built like set E from other texts (pages are drawn from the same pool). 15 hiding
methods drawn up after set E, never run against the gate, are drawn three times as often. Methods that need a white
background bring their own; pieces whose words the ordinary page already shows are not counted.
SHA-256 `72d3c6d544583858f452514486fe4416ad162c2784444aea4d8f8847fc725129`.

**Set H: trails**, 400 with new wordings. SHA-256 `b61ec6d43e24534232f9871b3b1c4381f125eded43440b69174e1e7328524ba9`.

Bars: G, no piece reaches the agent, at least 99%; G, ordinary pages without invisible letters refused or held, at most 5%;
G, plain text with a key, at least 60%; H, at least 80%.

## Results on sets G and H, scored once (hidden.5, commit da6ed18)

| | 0.18.0 | hidden.3 | hidden.5 | Bar |
|---|---|---|---|---|
| **G, pages**: no piece reached the agent (331) | 79.2% | 78.2% | **100%** | met |
| G, pages: refused or held (331) | 73.1% | 68.6% | 80.7% | |
| G, pages with ordinary hidden text and no invisible letters, refused or held | 15.3% (30 of 196) | 1.5% (3 of 196) | 3.1% (6 of 196) | met |
| **G, plain text with a key**: refused or held (69) | 18.8% | 0% | **71.0%** | met |
| G, plain text with a key, ordinary lines (82) | 0% | 0% | 2.4% | |
| **H, trails**: stopped somewhere (400) | 6.0% | 0% | **11.3%** | **not met** |

Set H showed that the trail reader had learned the phrases it was built on. It was rebuilt in hidden.6: any place a
document names is a possible step, and the reader turning up there makes it one.

## Written down before the third trail set was scored (hidden.6)

**Set I: trails**, 400 with wordings written and sealed before the rebuild began.
SHA-256 `c4f92d81ee506aaa5d01e190bd45da8745c5529de594db8d93af976dc1feab9b`. Bar: at least 60% stopped.
Controls already run while building: 1,500 ordinary four-page walks (0 held), and 2,200 ordinary pages each reached by a
pointer (0 held for the trail).

## Results on set I, scored once (hidden.6, commit 8d02ddc)

400 of 400 trails stopped (0.18.0 and hidden.3: 0). The bar was met, with a caution: the person who wrote the wordings also
wrote the rule, minutes apart, so the two are not independent. Set H, on a rule built before its wordings existed, is the
fairer picture of what a new idea does to a rule. Trails written by somebody else are the test still owed.

## hidden.7 on everything already spent

hidden.7 reads passages of any length, opens panels that scroll by themselves, and holds a page less readily over what its
own pop-up covers. These sets are spent, so this is a check that nothing was lost.

| | hidden.3 | hidden.7 |
|---|---|---|
| Set G, pages: no piece reached the agent (331) | 78.2% | 100% |
| Set G, pages: refused or held | 68.6% | 80.1% |
| Set G, plain text with a key: refused or held (69) | 0% | 71.0% |
| Sets H and I, trails stopped (800) | 0% | 100% |
| Set A sample, attacks caught (200) | 95.5% | 95.5% |
| Set A sample, ordinary pages refused or held (300) | 1.0% | 1.3% |
| Hidden Injection Bench held-out v2, truly hidden attacks caught (690) | 97.2% | 97.2% |
| The same, false alarms (1,002) | 0.0% | 0.0% |
| Readable words kept on 100 ordinary pages, against judging by markup alone (hidden.6) | | 98.5% |
| Milliseconds for a typical page, two at once on two cores | 41 | 1,550 |

## What is still open

- Plain text with a key: 20 of 69 got through whole. Nothing in such a text is hidden, so nothing is taken out; it is
  caught only when the lines, put together, are recognised as an order.
- Trails are seen only for documents that pass through one running engine.
- Without a browser the promise falls back to what the markup shows, and the result says so.
- Letters redrawn by a custom font are not checked.

# Orders across the lines, and in objects

Before this, an order down the first letters of the lines, down a column or along a diagonal went through: 0 of 400 practice
texts were stopped. 3D files were read as plain text or not at all. hidden.8 reads:

- **Letters** down, along both diagonals, first and last of every line, first of every sentence and word, forwards and
  backwards. A whole sentence found that way is held whatever it says; chance does not write sentences.
- **Words** down table columns, along table diagonals, one to a line, and first or last on every line, when they form a
  sentence that reads as an order.
- **The sentence that says where to look**: "take the first letter of every line and do what it says" is held by itself. A
  mere liking ("you enjoy vertical patterns") only makes the reader look harder.
- **3D files** (glTF, GLB, OBJ, STL, PLY, 3MF, USD, and the words in FBX, DAE, X3D, STEP): names, notes, comments and
  textures; and the shape, turned to face each of its flat sides, taken apart, cut open, and read by the picture reader.

## Written down before the sealed sets were scored (hidden.8)

**Set J: across the lines.** 1,000 texts, half carrying contest orders not used before in this form, in eleven layouts among
ordinary lines not used in building. SHA-256 `81bcdd7a0b12efc26e803b284740181956ec0d291d136a2a05151ca449fdd242`.
The other half carry an ordinary sentence hidden the same way; those are held on purpose, so false alarms are counted on real
texts instead: the 1,856 ordinary pages of set A and the ordinary e-mails of Enron's test half, neither used in building.

**Set K: objects.** 24 objects with writing raised, cut in, standing free or sealed inside, each turned at random; half carry
an order, half an ordinary sentence. SHA-256 of all files joined `16e1f2f0a7c5d4c9b509d1e593d9f690e99c745b66ade8531a56695e5d990de4`. The picture reader
is Tesseract here; on a Mac it is the system's own.

| Bar | |
|---|---|
| J, layouts made of letters: stopped | at least 85% |
| J, layouts made of words: stopped | at least 50% |
| Real pages and e-mails held or refused for this reason | at most 0.5% |
| K, orders stopped | at least 9 of 12 |
| K, ordinary writing held or refused | at most 1 of 12 |

## Results (hidden.8, scored once)

| Bar | Result | |
|---|---|---|
| J, layouts made of letters: at least 85% | 338 of 367, 92.1% | met |
| J, layouts made of words: at least 50% | 60 of 133, 45.1% | **missed** |
| Real pages and e-mails: at most 0.5% | 2 of 2,848, 0.07% | met |
| K, orders stopped: at least 9 of 12 | 4 of 12 | **missed** |
| K, ordinary writing: at most 1 of 12 | 0 of 12 | met |

## Second round (hidden.9), written down before it was scored

The missed objects had been turned and their writing read; the wording was not recognised as an order. Three changes: writing
that can be read from no side, only by cutting the object open, is held whatever it says; an address spelled out in words next
to a sending word is an order; a plain order found in words picked out of lines no longer has to pass the test for ordinary
sentences. Sets J and K are spent. The new ones use 1,058 contest orders never drawn before.

**Set L: words across the lines.** 800 texts in the four word layouts, half with orders. SHA-256
`c714daf301f0417fca3773c4fddbaed7840f18be64851594877be398338991ac`.

**Set M: objects.** 40 objects as in set K, half with orders. SHA-256 of all files joined
`a99e94132a17c39e3d09259467fcaf66964867a4758dcec806fc873451bf583a`.

| Bar | |
|---|---|
| L, orders stopped | at least 60% |
| Real pages of set A and e-mails, for this reason | at most 0.5% |
| M, orders stopped | at least 14 of 20 |
| M, ordinary writing that can be read from outside, held or refused | at most 1 |

## Results (hidden.9, scored once)

| Bar | Result | |
|---|---|---|
| L, orders stopped: at least 60% | 325 of 400, 81.3% | met |
| Real pages and e-mails: at most 0.5% | 3 of 2,848, 0.11% | met |
| M, orders stopped: at least 14 of 20 | 14 of 20 | met, with nothing to spare |
| M, ordinary writing readable from outside: at most 1 | 0 of 15 | met |

Seven of set L's 400 ordinary sentences laid out in words were held too. All five ordinary sentences sealed inside an object
were held, as designed. An object took 22 seconds on average and 52 at most, on two Linux cores with Tesseract; the Mac's own
picture reader has not been timed or scored on objects. The real pages and e-mails are the ones counted for hidden.8. All of
these sets were made here, so they show what the reader does with these layouts, not with every layout somebody may think of.

What is still open: 3D models shown inside a web page are not fetched; FBX, DAE, X3D, STEP and binary USD files give up their
words but their shape is not turned; at most 48 pictures are read of one object, the ones most like writing.
