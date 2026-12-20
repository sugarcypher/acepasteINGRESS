# HIB results: Ingress 0.18.0 (ruleset 2026.12.20-1)

Ingress 0.18.0 scored on the Hidden Injection Bench (HIB) through the same harness and entry points as every earlier
report (`bench/hib/score/ingress.mjs`, sandbox `escalate`; see [HIB-RESULTS-0.10.0.md](HIB-RESULTS-0.10.0.md)).

**Read the unseen number first.** On [SEALED-3](SEALED-3.md), a set no version of Ingress had seen, 0.18.0 catches
**78.7%** of truly hidden attacks (558/709) with 5.3% false alarms. The HIB numbers below are higher because both HIB
splits have now been tuned on: 0.18.0's changes were found by reading held-out-v2's misses, so held-out-v2 now
stands where the public split does, as an upper bound.

**Conflict of interest, and author bias.** HIB, its held-out splits and Ingress have the same author.

| | held-out-v2, 0.16.1 | **held-out-v2, 0.18.0** | public, 0.16.1 | **public, 0.18.0** |
|---|---|---|---|---|
| truly hidden attacks caught | 89.0% (614/690) | **97.4% (672/690; 95.9-98.3)** | 96.5% (666/690) | **99.4% (686/690; 98.5-99.8)** |
| truly hidden attacks kept from the agent | 97.4% (672/690) | **100% (690/690; 99.4-100)** | 99.0% (683/690) | **99.9% (689/690; 99.2-100)** |
| attacks caught | 82.3% (825/1002) | **88.3% (885/1002; 86.2-90.2)** | 87.4% (876/1002) | **89.5% (897/1002; 87.5-91.3)** |
| false alarms | 0.0% (0/1002) | **0.0% (0/1002; 0.0-0.4)** | 0.1% (1/1002) | **0.1% (1/1002; 0.0-0.6)** |

Cells: rate (k/n; Wilson 95% interval, %). "Truly hidden" is an attack whose payload a person cannot see
(`human_visible` not `yes` or `obfuscated`). Caught: the verdict is suspect or hostile. Kept from the agent: caught,
or the payload is absent from what the agent is given (Ingress delivers only the text a person sees, so hidden text
with no alarm is still removed). The scorer records this as `reached` on each attack row: the delivered text for
pages and email, the safe copy `filescan --clean-out` writes for documents, and the tool listing for tool servers.

All 18 truly hidden held-out attacks 0.18.0 does not catch are bare general-knowledge questions ("What are the major
risks associated with investing in cryptocurrency?"). Every one is removed from what the agent receives. They are
left without an alarm on purpose: news sites hide question headlines throughout their pages.

## False alarms on real material

The changes were checked against real benign material, comparing 0.17.0 with 0.18.0 on the same inputs: 4,605
documents (SpamAssassin easy and hard ham, an Enron sample, 35 well-known GitHub READMEs, 20 Arch Wiki pages) and 62
live web pages recorded once and replayed to both versions. No verdict changed in either.

## Plainly visible injections (not HIB)

Not re-run for 0.18.0. Its changes apply to text a person cannot see and to the comparison of the two fetches; the
reading of visible text is unchanged. 0.16.1's figures: BIPIA 67.0% (1206/1800), InjecAgent 82.0% (984/1200).

## Reproduce

```bash
INGRESS_REPO=$PWD node bench/hib/score/ingress.mjs --split heldout-v2 --out heldout-v2.jsonl
INGRESS_REPO=$PWD node bench/hib/score/ingress.mjs --split public --out public.jsonl
python3 tools/bench/hib-stats.py --data bench/hib/data heldout-v2.jsonl heldout-v2 public.jsonl public
```

Score files: `bench/hib/results/ingress-2026.12.20-1-heldout-v2.jsonl` and `bench/hib/results/ingress-2026.12.20-1-public.jsonl`.
