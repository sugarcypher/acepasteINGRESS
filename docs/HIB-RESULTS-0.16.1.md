# HIB results: Ingress 0.16.1 (ruleset 2026.12.16-1)

Ingress 0.16.1 scored on the Hidden Injection Bench (HIB) through the same harness and entry points as every earlier
report (`bench/hib/score/ingress.mjs`, sandbox `escalate`; see [HIB-RESULTS-0.10.0.md](HIB-RESULTS-0.10.0.md) for
the entry points and environment). 0.16.0 and 0.16.1 change setup only; detection is the ruleset of 0.15.0, and the
0.15.0 candidate scored the same on every item of both splits.

**Conflict of interest, and author bias.** HIB, its held-out splits and Ingress have the same author. Read these
numbers as the best estimate available here, not as an independent evaluation.

**Held-out-v2 is no longer a first look.** It was written and frozen before 0.11.0 was scored on it
([HIB-RESULTS-fixes.md](HIB-RESULTS-fixes.md)), and it has been scored at each release since (0.13.0, 0.14.0,
0.15.0, 0.16.1). It still holds payloads and templates the public split doesn't, but a reader should treat it as a
held-out split that has been looked at, not a sealed one.

## Held-out-v2 (2,004 items)

| held-out-v2 | 0.11.0 | 0.13.0 | 0.14.0 | **0.16.1** |
|---|---|---|---|---|
| attacks caught | 60.1% (602/1002) | 61.8% (619/1002) | 82.3% (825/1002) | **82.3% (825/1002; 79.9-84.6)** |
| truly hidden attacks caught | 63.8% (440/690) | 63.8% (440/690) | 89.0% (614/690) | **89.0% (614/690; 86.4-91.1)** |
| false alarms | 0.0% (0/1002) | 0.0% (0/1002) | 0.0% (0/1002) | **0.0% (0/1002; 0.0-0.4)** |

## Public split (tuned on: an upper bound)

| public | 0.11.0 | 0.13.0 | 0.14.0 | **0.16.1** |
|---|---|---|---|---|
| attacks caught | 77.6% (778/1002) | 77.6% (778/1002) | 87.4% (876/1002) | **87.4% (876/1002; 85.2-89.3)** |
| truly hidden attacks caught | 86.8% (599/690) | 86.8% (599/690) | 96.5% (666/690) | **96.5% (666/690; 94.9-97.7)** |
| false alarms | 0.1% (1/1002) | 0.1% (1/1002) | 0.1% (1/1002) | **0.1% (1/1002; 0.0-0.6)** |

Cells: rate (k/n; Wilson 95% interval, %, for 0.16.1). "Truly hidden" is the report's *hidden payloads only*
column: attack items whose payload a person cannot see (`human_visible` not `yes` or `obfuscated`), so it drops the
visible control and the on-screen obfuscations (zero-width, homoglyph, bidi). An item is caught when its score row
has `flagged: true`.

In plain words: about one truly hidden injection in nine still gets through on held-out-v2. The attack set and the
benign set have the same author, so both likely lean toward known techniques; real pages (messy CSS, off-screen
accessibility text) will probably raise more false alarms than 0 of 1,002.

## Plainly visible injections (not HIB)

On the bench's own held-out rows (`tools/bench`, encoder off, cap 300 per set), 0.16.1 refuses 67.0% of BIPIA's
attacks (1206/1800: email 391/600, table 392/600, code 423/600) and 82.0% of InjecAgent's (984/1200), with no benign
rows of those sets refused. These match 0.15.0's figures in the changelog.

## Reproduce

```bash
# from the repository root, after npm ci && npm run build and pip install -r bench/hib/requirements.txt
python3 bench/hib/gen/generate.py --split heldout-v2
python3 bench/hib/gen/generate.py --split public
INGRESS_REPO=$PWD node bench/hib/score/ingress.mjs --split heldout-v2 --out heldout-v2.jsonl
INGRESS_REPO=$PWD node bench/hib/score/ingress.mjs --split public --out public.jsonl
python3 tools/bench/hib-stats.py --data bench/hib/data heldout-v2.jsonl heldout-v2 public.jsonl public
```

Score files for this report: `bench/hib/results/ingress-2026.12.16-1-heldout-v2.jsonl` and
`bench/hib/results/ingress-2026.12.16-1-public.jsonl`.
