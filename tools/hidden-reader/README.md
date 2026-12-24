# The small text model

`build.py` gathers the training rows, `train.py` fits a character and word n-gram model and writes
`packages/core/src/hidden-model.ts`. Trained 2026-12-23.

| Text | Licence | Used as |
|---|---|---|
| BrowseSafe-Bench, training half (Perplexity) | MIT | hidden and shown page text; hidden attacks |
| nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 (NVIDIA) | CC BY 4.0 | injection texts, with addresses varied |
| rikka-snow/prompt-injection-multilingual | MIT | injections and ordinary text in several languages |
| Hidden Injection Bench wordings already used for tuning (`bench/hib`) | see `bench/hib/NOTICE.md` | injections and ordinary requests |
| Comments in open-source code | - | ordinary text; not redistributed |
| `phrases.py` | this repository | written for this model, eighteen languages |

## Word list

`words.py` makes `packages/core/src/lattice-words.ts`: common words, letter pairs and word pairs, counted in the training half
of the Enron e-mail corpus, Conceptual Captions and package documentation. It holds counts and single words, no sentences.
