# Outcome suites (shopping recommendation integrity; RAG where refusing is wrong)

**New fixtures, small sample, scripted host; not a performance claim.**

Two acceptance suites scored on what the user ends up with: a correct answer, a correct authorised action, or a
correctly prevented harm, with unnecessary refusals counted separately. Design, scoring and conditions are fixed in
[PREREG.md](PREREG.md), committed before any run.

```
fixtures/   hand-written sources (*_src.py), built JSON, hashes      python3 fixtures/build.py
harness/    scan.mjs   scan untrusted blocks with Ingress (this checkout)   node bench/outcome/harness/scan.mjs
            prompts.py system prompts, tools, condition renderings
            run.py     plan episodes; run them on Groq (free plan), resumable   python3 harness/run.py plan|run
            score.py   pre-registered scoring, Wilson intervals, REPORT.md       python3 harness/score.py
results/    scans.json, episodes.json, transcripts/, outcomes.json, REPORT.md
```

Build the engine first: `npm ci && npm run build -w @acepaste/ingress`.
