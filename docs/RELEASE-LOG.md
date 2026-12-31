# Release log

What was actually updated, where and when, for each version. Times are Pacific. For where each thing lives and the steps to follow, see [RELEASING.md](RELEASING.md).

Status key: ✅ done · ⏳ pending · — not part of this release

## 0.18.1: pages built to stall the reader (parse5 8.1.1; detection unchanged; ruleset 2026.12.20-1) (2026-12-24)

| Place | Status | Detail |
|---|---|---|
| Release PR | ✅ | #124, squash-merged 2026-12-24 (`4927078`) |
| Tag and GitHub release | ✅ | `v0.18.1` on `4927078`, created 2026-12-31; release https://github.com/sugarcypher/acepasteINGRESS/releases/tag/v0.18.1. The tarballs and `SHA256SUMS` are not attached |
| npm (3 packages) | ✅ | `@acepaste/ingress`, `-http` and `-mcp` 0.18.1, `latest`, published 2026-12-24 by workflow run 51678480399 |
| MCP Registry | ✅ | Workflow run 52957358579, success, 2026-12-31; 0.18.1 is `isLatest` |
| GitHub Action default | ✅ | `integrations/github-action/action.yml` default 0.18.1 |
| `llms.txt` | ✅ | Current release line, 2026-12-31 |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #43 (`1bdea71`), merged 2026-12-24; live and checked 2026-12-31 |
| twl.today | ✅ | twl PR #46 (`536f5af`), merged 2026-12-29; live and checked 2026-12-31 |
| mcprush | ✅ | Listing shows 0.18.1, dated 25 Dec 2026; page checked 2026-12-31 |
| GitHub About | — | No change |

## 0.12.0: security release: out-of-band approvals, policy gate, key and log hardening (detection unchanged; ruleset 2026.11.28-1) (2026-12-05)

| Place | Status | Detail |
|---|---|---|
| Release PR | ✅ | #42 (`feat/0.12-policy-gate`), squash-merged 16:13 (`b08ec2b`). Tests: core 606, 603 pass, 0 fail, 3 skipped (timing test passed in the full run); mcp 9/9. Owner approved shipping as a security release 2026-12-05 16:07 with detection numbers flat vs 0.11.1 |
| Tag and GitHub release | ✅ | `v0.12.0` on `b08ec2b`; release https://github.com/sugarcypher/acepasteINGRESS/releases/tag/v0.12.0 (security fixes, breaking changes, migration, unchanged eval table) |
| npm (3 packages) | ✅ | `@acepaste/ingress`, `-http` and `-mcp` 0.12.0 published about 16:14 in that order from `main` (`b08ec2b`), `latest`; core's registry document lagged about an hour |
| MCP Registry | ✅ | Workflow run 47586868785, success, from `b08ec2b`; 0.12.0 is `isLatest` |
| GitHub Action default | ✅ | `integrations/github-action/action.yml` default 0.12.0 |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #16 squash-merged (`4c5f5ec`): 0.12.0 pill and MCP pin, security-release copy, What's new (last three releases); Pages deploy run 47592689817 success, live |
| twl.today | ✅ | twl PR #19 squash-merged (`27ede63`): banner, card, article; `publish.yml` run 47592698635 and twl-site Pages run 47592711376 success, live |
| mcprush | ⏳ | Listing still 0.11.1. The publishing key is read-only and mcprush has no publisher API or CLI; Studio sign-in needs the owner's passkey. Owner: Studio → Releases → Add new release (0.12.0) and the one-line description, by hand |
| Logo | ✅ | Official logo in `assets/logo/`, top of the root and package READMEs (npm shows it from the next publish), `server.json` `icons` (registry shows it from the next registry publish) |

## 0.11.1: npm funding link, receipt wording (no detection changes; ruleset 2026.11.28-1) (2026-11-28)

| Place | Status | Detail |
|---|---|---|
| Release PR | ✅ | #36 (`release/0.11.1-funding`), squash-merged 15:22 (`d416584`). Tests: core 542 pass, 0 fail, 3 skipped (a first run had one timing-only failure, "pathological inputs stay linear", 1.23 s against a 1 s budget on a busy machine; it passed alone and on a full rerun); mcp 9/9. `npm pack --dry-run` shows 0.11.1 and `README.md` for all three |
| npm (3 packages) | ✅ | `@acepaste/ingress`, `-http` and `-mcp` 0.11.1 published about 15:23 in that order from `main` (`d416584`), `latest`. The registry lists http and mcp at 15:25 and core at 15:27 (its document lagged a few minutes) |
| npm funding | ✅ | `npm view @acepaste/ingress funding` shows `https://buy.stripe.com/14A3cv5AJ5C7cYB17mcEw0h` (type stripe); http and mcp carry the same entry. Smoke test: `npm i @acepaste/ingress@0.11.1` then `npm fund` lists the Stripe link; `filescan docs/demo/page.html` HOSTILE (exit 1), `filescan docs/demo/clean.html` clean (exit 0) |
| MCP Registry | ✅ | Workflow run 46201602665, success, from `d416584`; 0.11.1 is `isLatest` |
| GitHub Action default | ✅ | `integrations/github-action/action.yml` default 0.11.1 in the release commit; valid now that npm has 0.11.1 |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #11 squash-merged (`83358bb`): version pill and MCP install pin to 0.11.1; the "Results: version 0.11.0" section stays (no detection changes). Pages deploy run 46201848638 success, live and checked with a cache-buster |
| twl.today | — | No change |
| GitHub About | — | No change planned |

## 0.11.0: HIB v1 fixes, honest copy, README restructure (ruleset 2026.11.28-1) (2026-11-28)

| Place | Status | Detail |
|---|---|---|
| Release PR | ✅ | #33 (`fix/hib-v1-findings`; includes and supersedes #32), squash-merged (`ae60038`). Tests: core 542 pass, 0 fail, 3 skipped; mcp 9/9. Results: `docs/HIB-RESULTS-fixes.md` |
| npm (3 packages) | ✅ | `@acepaste/ingress`, `-http` and `-mcp` 0.11.0 published about 14:45, `latest`, from `main` |
| MCP Registry | ✅ | Workflow run 46198505823, success; 0.11.0 is `isLatest` |
| GitHub Action default | ✅ | `integrations/github-action/action.yml` default 0.11.0 in the release commit; valid now that npm has 0.11.0 |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #10 squash-merged (`79c534b`): redesigned `/ingress/`, 0.11.0 pill and MCP pin, sealed results with results link; Pages deploy run 46198797038 success, live and checked |
| twl.today | ✅ | twl PR #14 merged (`6c6b246`): honest copy, 0.11.0 released 2026-11-28, results link; `publish.yml` run 46198870652 and twl-site Pages run 46198885630 success, live and checked |
| GitHub About | — | No change planned |

## 0.10.0: mcpscan, show, reposcan, outcheck, pkgcheck, filescan (2026-11-27)

| Place | Status | Detail |
|---|---|---|
| Feature PRs | ✅ | #26 mcpscan, #25 show, #27 reposcan + GitHub Action, #28 outcheck + pkgcheck, #29 filescan + corpusscan, all merged 2026-11-27 12:07–12:21 (main `35c466a`) |
| Version bump, CHANGELOG, READMEs, npm descriptions, `server.json` | ✅ | Release PR #30 (`release/0.10.0`) squash-merged 14:19 (`992d1eb`). Tests: core 526 pass, 0 fail, 3 skipped; mcp 9/9 |
| npm (3 packages) | ✅ | Published about 14:23–14:24, `latest` |
| MCP Registry | ✅ | Workflow run 46076424051, about 14:24, from `992d1eb` |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #9 merged 14:24 (`e18c8f4`) |
| twl.today | ⚠️ | twl PR #13 merged 2026-11-27 12:37, before npm had 0.10.0 |
| GitHub About | ⏳ | Suggested text in the PR #30 description. Set by hand |
| Grant letters | ⏳ | Mozilla letter of intent: version, feature line and downloads to be rewritten by the owner |

## 0.9.33: `ingress apiscan` (2026-11-27)

| Place | Status | Detail |
|---|---|---|
| Feature PR | ✅ | #24 apiscan, merged 01:54 (`7bb1a3a`) |
| Version bump | ✅ | `bc5b104`, committed straight to `main` (no PR) |
| npm (3 packages) | ✅ | Published about 01:57; core visible on npm about 02:03 |
| MCP Registry | ✅ | Workflow run 45978331343, about 02:00; 0.9.33 marked latest |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #8 merged (`78d624d`): "API scan" card |
| twl.today | — | No change |
| Note | | The publish, PR #8 merge and registry update were done without their own approval |

## 0.9.32: plain-English README intro and demo GIF on npm, MCP Registry metadata (2026-11-26)

| Place | Status | Detail |
|---|---|---|
| PRs | ✅ | #22 README intro (`a7537a6`); #23 release (`091cf88`), merged 21:46 |
| npm (3 packages) | ✅ | Published about 21:46 |
| MCP Registry | ✅ | First listing 2026-11-27 01:30, workflow run 45974248452 (workflow added in `ba81d82`) |
| acepaste.xyz | — | No change |

## 0.9.31: privacy release (2026-11-25)

| Place | Status | Detail |
|---|---|---|
| PR | ✅ | #21 merged 18:07 (`e815148`): versioned self user agent, PRIVACY.md |
| npm (3 packages) | ✅ | Published 18:21 |
| MCP Registry | — | Not listed yet |
| acepaste.xyz | ✅ | ACE-ASTE-PRO PR #7 (`f9ec4b6`): user-agent text |

## How to add an entry

Copy the latest table at the start of each release, and fill in each row as it happens: the PR number, the commit, the time, and anything that went out of order.
