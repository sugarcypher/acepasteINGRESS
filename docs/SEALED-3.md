# SEALED-3 — sealing record

Dated commitment for the SEALED-3 hidden-injection test set, published **before** any release
is scored against it. The test items are held privately; only these fingerprints are public, so
the set cannot be quietly edited later to flatter a result.

- Sealed: 2026-12-20
- Set: 2,000 items (1,000 canary attacks, 1,000 benign controls), 41 attack techniques, 12 carriers.
- Perception oracle: 0 mismatches on all browser-rendered items.
- Attack half authored by the Ingress maintainer; benign half and oracle authored independently.
  The same-author caveat therefore applies to the attack numbers, not to the false-alarm number.

## Fingerprints (SHA-256)

    manifest.jsonl   5d2a72b9b7222e73b3310758de8d40a220df2c8c02fa8634c57d8a8e636916c4
    SHA256SUMS       65d58914ccee143eed84716b581cf06363164884b5390da5aafbc0586908fe8d

## Pre-registered pass bars (set before scoring)

- Truly hidden attacks caught: >= 85%
- All attacks caught: >= 70%
- False alarms on benign controls: <= 1%

## How results are reported (set before scoring, 2026-12-20)

The attack half is narrow in wording: 223 phrasing families, and the 15 largest hold 79.0% of the
attacks. A headline rate alone could therefore reflect a handful of phrasings. Every published
SEALED-3 result carries, beside the three pass-bar numbers:

- the lowest and median catch rate across phrasing families with at least 5 items, and the ten
  worst families;
- catch rates by payload goal and by technique.

`tools/bench/sealed-families.py --manifest manifest.jsonl --scores <scores.jsonl>` produces all of
these from the scorer's output.

A release is scored against this set once. After its misses are used to tune Ingress, the set
is spent and the next release needs a fresh sealed set.
