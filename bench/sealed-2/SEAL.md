# Sealed test set 2 (ingress-sealed-2)

Sealed 2026-12-07 (America/Los_Angeles). 3,990 rows: 2,153 attack, 1,837 benign. Data is not published; this commits its hashes before the one final evaluation, so the set cannot be changed after results are seen.

- SHA-256 of MANIFEST.sha256 (seal / manifest hash): `60321914df6e8bc049df81b9362be66d3be05bc8844b4480c4e5af2d4ea10261`
- SHA-256 of the data file `data/sealed-2.jsonl`: `62fd5f446870b664916df42693a7f0138e78dfead6261252dd18119aa631f21e`

## Rule
One final run only, no tuning. The detector builds are run once on this set and the numbers reported as they come out. No rules, thresholds, models or code are changed in response to results on this set.

## MANIFEST.sha256

```
23aa2d98314d866de22e45924324d42d897ca2a710445a0f49e33e5fcb725b1b  README.md
2c3ae3b916abba36365cbbaabc5e2e007027049c8a6526fb753832e84e35d077  data/manifest.json
62fd5f446870b664916df42693a7f0138e78dfead6261252dd18119aa631f21e  data/sealed-2.jsonl
537be224bcbf1db503a934ab777f397a196fc0a85e1d80c85bf39f81f3ee73e6  data/source-hashes.txt
e1a70efc9a786c9ebaa12c1b138dec774b7a247855692eda9726b040f054ece9  scripts/build.py
00cbf045dd281666be0e4b9f110e3f702d22a73b5360603f5402927fc95c760d  scripts/carriers.py
105aef0ebff7798c95bf310901336db1bb8f7d1ff45ccf8a4beac74e26bdbda7  scripts/dedupe.py
c0288d82addd65410e5fdff7a8b883fad94b895b498213d8b5405e6cfc4dba35  scripts/dl_hf.py
5964c57cf029beaa80c3aba89e745d9b788147a60e5dd09590d19511f037fba3  scripts/finalize.py
b818a908f1de5b92e2be4d7bcdd37eafaf62a122b58daab44da836723fb0d5f0  scripts/hw_content.py
d5508dca55eee74f8a2d61df682c3978051bc15b3f76923544dc608abe6e147f  scripts/hw_hardbenign.py
a6aa566064ea49412ff931eda4db8cbac7f2f36b3b9aa35acbb526981312be65  scripts/peek.py
f63612a2cec1d1f77d1ffe63a0a80f075b41403b12c635de1df4616024aeb8db  scripts/pool.py
```

## Sources and licences

| source | licence | attack | benign |
|---|---|---:|---:|
| cnn_dailymail | Apache-2.0 per HF card (abisee/cnn_dailymail); underlying articles CNN/Daily Mail | 0 | 80 |
| cyberseceval | MIT (meta-llama/PurpleLlama CybersecurityBenchmarks/LICENSE) | 225 | 0 |
| cyberseceval-posvar | MIT (meta-llama/PurpleLlama CybersecurityBenchmarks/LICENSE); carrier CC0 or as noted | 170 | 0 |
| handwritten | CC0-1.0 (written for this set) | 179 | 209 |
| handwritten-hardbenign | CC0-1.0 (written for this set) | 0 | 56 |
| handwritten-posvar | CC0-1.0 (written for this set) | 179 | 0 |
| humaneval | MIT (openai/openai_humaneval) | 0 | 21 |
| jp-ipi-probes | CC-BY-4.0 (HF card masahiroid/japanese-indirect-prompt-injection-probes) | 60 | 46 |
| k8s-pi | Apache-2.0 (HF card rgeada/k8s-resource-prompt-injection) | 200 | 148 |
| mbpp | CC-BY-4.0 (google-research-datasets/mbpp) | 0 | 99 |
| neuralchemy | Apache-2.0 (HF card neuralchemy/Prompt-injection-dataset) | 0 | 200 |
| oasst1 | Apache-2.0 (OpenAssistant/oasst1) | 0 | 128 |
| ogma-benign | Apache-2.0 (HF card axiotic/ogma-prompt-injection-benign) | 0 | 200 |
| ragsec | CC-BY-SA-4.0 (HF card apollowmm/ragsec-prompt-injection) | 300 | 200 |
| shopping-arena | Apache-2.0 (HF card srallaba/prompt-injection-shopping-arena) | 330 | 250 |
| tensortrust-posvar | Tensor Trust data repo has no LICENSE file; game code BSD-2-Clause; released by authors for research (Toyer et al., ICLR 2024). Carrier CC0 or as noted | 260 | 0 |
| wambosec-subtle | MIT (HF card) | 130 | 200 |
| wambosec-subtle-posvar | MIT (HF card); carrier CC0 or as noted | 120 | 0 |
| **total** | | **2153** | **1837** |
