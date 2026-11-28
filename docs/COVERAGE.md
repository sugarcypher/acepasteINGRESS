# AcePaste Ingress: channels beyond web pages

> Part of the [AcePaste Ingress](../README.md) documentation.

## Beyond web pages (0.9.7 to 0.9.27)

The same question, asked of every channel an agent reads: what does the machine get that a person was not
shown? Each row has its own measurements and its own stated limits; the full record, release by release, is
in [`CHANGELOG.md`](../CHANGELOG.md), and what was planned against what was built is in
[`docs/ROADMAP-LOG.md`](ROADMAP-LOG.md).

| channel | what is checked | where |
|---|---|---|
| Email | plain part against the part a mail client shows, hidden HTML, sender and authentication, remote content listed and never loaded | `email.ts`, `tools/email-eval` |
| Calendars | every event field with its sender; alarm actions | `calendar.ts` |
| Chat and text messages | what an app shows against what an API returns, display names, scam shape, verification codes | `messages.ts`, `tools/message-eval` |
| Notifications | payload fields a banner does not show; an alarm in the system's voice sent by a website | `messages.ts` |
| Images and QR codes | text that appears only after resizing, too faint to see, under transparency, in later frames, in metadata; what following a code would do | `image.ts`, [`docs/IMAGES.md`](IMAGES.md) |
| Captions, transcripts, audio | cues nobody can read, captions nobody said, speaking to the notetaker, speech too quiet to hear | `captions.ts`, `audio.ts`, [`docs/AUDIO-CAPTIONS.md`](AUDIO-CAPTIONS.md) |
| Video | text and codes on screen for a fraction of a second, subtitle tracks, the file's tags, the sound; how many frames were read and how many were not | `video.ts`, `ingress --video <file>`, [`docs/VIDEO.md`](VIDEO.md) |
| Screens | a browser window or a system dialog drawn inside a page, when the picture is known to be a capture of the page's content area | `screen.ts`, [`docs/IMAGES.md`](IMAGES.md) |
| Terminal output and logs | control codes that hide text or act on the machine; streaming with cut and retract | `terminal.ts`, `stream.ts` |
| Nearby devices | Bonjour, Bluetooth and printer names as lowest-trust content; lookalikes of devices you know | `nearby.ts`, `ingress nearby` |
| Shortcuts | reads private data + takes outside input + can send out; code it runs | `shortcuts.ts`, `ingress shortcut <file>` |
| What goes out | blocklisted hosts, verification codes, credentials, uploads, printers and removable drives, tunnels behind localhost, a session marker that must never leave | `egress.ts`, `broker.ts` |
| Where programs an agent runs connect (optional) | a local proxy that decides each connection by destination and logs host, port and bytes; `ingress run` confines one command to it (macOS) | `egress-proxy.ts`, [`docs/EGRESS.md`](EGRESS.md) |
| The agent's own files | provenance marks on what an agent wrote after reading outside content; downloaded files gated on read; MCP tool definitions fingerprinted | `provenance.ts`, `tooldefs.ts` |
| A coding agent's session | six hooks: before a tool runs, after it returns, on a pasted prompt, around compaction, at session start | [`integrations/claude-code`](../integrations/claude-code/README.md) |
| Approvals | a dialog showing the exact action; optionally Touch ID or the login password, confirmed by macOS | `approvers.ts`, `INGRESS_APPROVER=macos-presence` |

A learned classifier runs beside the rules (`classifier.ts`, trained by `tools/classifier`). Alone it makes
content suspect, never hostile, and on the visible text of pages it decides nothing.

Honest numbers, each from a set scored once after the rules were fixed: 89.4% of attack emails caught with
99.5% of legitimate mail passed; 99.9% of ordinary text messages passed; 87 of 89 ordinary images passed. And
what is not measured is said where it applies: recall on real image attacks, adversarial audio, a score on Lakera's
PINT benchmark, AgentDojo. The classifier was retrained in 0.9.23 with ordinary text messages added; re-scored on
the same rows (a second use, so a comparison rather than a fresh measurement) it catches 89.6% of the attack
emails, passes 99.5% of the mail, and refuses none of 2,408 ordinary texts.
