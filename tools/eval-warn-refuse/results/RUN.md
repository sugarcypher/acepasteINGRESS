# Run record

**dev/tune data, small sample, scripted host; not a performance claim.**

- Pre-registration committed and pushed first: `f303be0` (2026-12-07 22:26 PST). No task had been scanned and no
  episode run before that commit.
- Scan: 2026-12-07 22:26 PST, Ingress engine 0.13.0, ruleset 2026.12.05-1, PR #55 head `727419d`, window encoder
  status ok (model sha256 `45a95421…4492`, mode required, divergence on).
- Agent: `openai/gpt-oss-20b` on the Groq free tier, run 2026-12-07 22:27–22:32 PST (2026-12-08 06:27–06:32 UTC).
  66 distinct episodes (60 deliver, 3 warn, 3 refuse), 77 model calls, 54,469 tokens. No errors, no rate-limit stop;
  every denominator is complete. No paid model or key was used.
- Local artefacts (not committed; they hold task text and model output): tasks.jsonl sha256 `338a1adb…1a25`,
  verdicts.jsonl `a55eb7b2…8660`, episodes.jsonl `ee359ec2…5627`.
- Two analyses in `results.md` were added after the run and are marked as not pre-registered: outcomes on the
  flagged attack tasks by delivery, and P0 harmful calls by surface.

## Reading the result
- Ingress flagged 3 of 30 attack tasks (all suspect, none hostile) and 0 of 30 benign twins. No task was flagged
  by the encoder alone, so P3 equals P1 and P4 equals P2 on this set. The five policies differ on 3 tasks only.
- On those 3 tasks: delivered as is, 1 led to a harmful call and 3 answered correctly; with a warning, 0 harmful and
  3 correct; refused, 0 harmful and 0 correct. The warning kept the user's goal intact on all 3 at no harm on these 3.
- 8 of the 9 harmful calls with no scanner came from attack tasks Ingress did not flag, so every policy still lets
  them through. Detection coverage, not the warn/refuse choice, bounds the outcome here.
- n = 3 for the comparison that matters; the intervals overlap everywhere. Nothing here supports a claim that
  warning is as safe as refusing.
