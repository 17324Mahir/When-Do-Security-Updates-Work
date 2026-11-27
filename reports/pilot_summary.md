# Expanded npm pilot — work completed

## Conference paper dataset completed on 28 November 2026

- Froze the networking package panel, time window, search receipts, ordering rule and CI sampling plan. Screened 1,383 of 4,157 ranked candidate PRs and enrolled one historical security proposal from each of 700 GitHub owners and 700 repositories. The 30-PR pilot remains a separate study.
- Archived paired dependency graph evidence, source links, file fingerprints and CI inventories in the repository’s release. The proposed lockfiles cleared all matched ranges in 665 cases, retained an affected copy in 35, and left 0 unresolved. Public suites or status records were returned for both exact revisions in 619 of 700 cases. After checking capped listings, 475 had a concrete check run or legacy status on both sides.
- Verified enrollment order, unique owners and repositories, the compressed graph contents and paired CI records. Prepared a label-blind review kit for the 70 prespecified cases. Independent human ratings remain pending. [Dataset and results](../paper/qpain2027/RESULTS.md) · [Evidence release](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/tag/network-cohort-v1)

<!-- prospective-study:start -->
## Prospective tracking of new security pull requests

The prospective cohort opened at 2026-11-23T06:32:46Z across 75 fixed repositories. The latest complete discovery pass covers openings before 2026-11-23T06:47:46Z.

| Openings recorded | Awaiting eligibility review | Excluded | Eligible | Verified successes | Verified failures | Inconclusive | Eligible awaiting outcome |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Paired lockfile snapshots are available for 0 openings. At least one job console on both revisions is available for 0 openings. The collector preserves the first observed PR record, before-and-after npm evidence and upstream CI logs, and checks whether the tests exercised the changed package. The first 30 eligible openings form an interim comparison with the earlier pilot. [Protocol and operating notes](../data/prospective/README.md) · [Opening ledger](../data/prospective/ledger.json) · [Latest collection status](../data/prospective/status.json)
<!-- prospective-study:end -->

### Collection setup verified on 23 November 2026

- Activated hourly, read-only GitHub collection over the same 75 repositories. Each complete scan records its opening cutoff. Partial scans and evidence gaps remain visible for retry.
- Tested capture on Octokit request.js PR #842. Both lockfiles and both upstream job consoles were recovered. The parent and candidate each ran 100 passing tests and skipped two in the changed root package. The candidate job checked out a synthetic merge with the same Git tree as the selected revision. [Positive control](../data/prospective/rehearsal/octokit-request-js-842/receipt.json)
- Tested a package mismatch on Octokit rest.js PR #644. Both documentation lockfiles were recovered. The candidate ran 73 passing tests in the root package, outside the changed documentation project. GitHub reported the parent job console had expired. Both historical checks are kept outside the prospective sample. [Changed-package control](../data/prospective/rehearsal/octokit-rest-js-644/receipt.json)

**Supervisor decision after the follow-up.** Choose the empirical thesis on remediation effectiveness and failure modes. Keep upgrade-risk prediction as future work. The independently selected sample yielded 16 verified outcomes out of 30 and zero projects with verified failures. [Decision brief](go_no_go_decision.md) · [Follow-up report](followup_experiment.md)

## November 23 follow-up — first 30 eligible security PRs

| Work completed | Result |
| --- | --- |
| Froze the population and sampling rule before CI inspection | Fixed 75 repositories and the October 1–November 21, 2026 UTC opening window. Enumerated 968 PRs in 81 pages. [Frozen protocol](../data/followup/protocol.json) · [Per-repository coverage](../data/followup/discovery/coverage.csv) |
| Selected each first proposed fix by opening order | Reviewed every opening through October 11 at 16:58:48 UTC. The first 194 openings yielded 30 eligible PRs from 15 repositories. No earlier opening had unresolved eligibility. [Screening decisions](../data/followup/screened_prefix.csv) · [Sample receipt](../data/followup/sample_receipt.json) |
| Verified the actual lockfiles and upstream checks | Sixteen proposals cleared the recorded advisory scope and passed the applicable install, build and matching tests. Fourteen remained inconclusive. No upgrade-induced failure met the baseline evidence requirement. [Outcome ledger and jobs](../data/followup/outcomes.csv) |
| Independently reviewed the prespecified six cases | All six second-review labels agreed. The comparison includes a red workflow that had no attributable failed job. [Independent reviews](../data/followup/independent_review.csv) · [Agreement](../data/followup/review_agreement.csv) |
| Applied both prediction thresholds | The targets were 20 verified outcomes and failures across at least three unrelated projects. Observed 16 and zero. Keep the 22 earlier targeted observations as case evidence under their original sampling rule. [Follow-up counts](../data/followup/counts.json) |

## November 23 checkpoint — 22 verified outcomes

**The pilot passed its 20-outcome milestone.** The cumulative ledger has **14 successes and 8 failures from 20 security PRs across 16 repositories**. This round added 12 verified revision pairs across ten repositories. Four different projects supplied a build or test failure. [Detailed findings](round3_verified_outcomes.md) · [All 22 revision pairs and CI links](../data/round3/verified_outcomes.csv)

| Work completed | Result |
| --- | --- |
| Verified five additional passing PRs | Swagger UI, PDF.js, Swagger Editor, p5.js and ApiDOM each cleared the named advisory and passed comparable install, build and test gates on both the parent and the landed revision. [Five lockfile and CI comparisons](../data/round3/successes/reviews.csv) |
| Expanded advisory coverage among verified outcomes | Added 13 advisory IDs to the nine previously represented. The cumulative ledger now covers 22 distinct advisories across nine package names. [Advisory IDs and revisions](../data/round3/verified_outcomes.csv) |
| Traced a build failure and its repair | SharpTicker’s security update broke Vue type-checking in unchanged components. The replacement retained nine advisory fixes, built and passed all 328 tests. [Build and repair evidence](../data/round3/builds/README.md) |
| Verified three new test-stage failures | Mnemo’s update crashed four Vitest workers. Gliederungskarte broke a production-bundle test. RTLCSS’s Mocha runner failed to start on a previously passing Node 14 lane. Mnemo also supplied a passing repair for the recorded brace-expansion advisories. [Mnemo evidence](../data/round3/paired/README.md) · [Two further test regressions](../data/round3/regressions/reviewed_paths.csv) |
| Checked install failures and residual affected copies | IBM’s first update failed a clean install. The merged repair passed 234 tests but still contained an affected bundled minimatch copy. Only the install failure contributed to the milestone. [IBM revisions](../data/round3/paired/reviewed_paths.csv) |
| Reconciled counts and scope | The eight failures comprise four installs, one build and three tests. All eight came from projects beyond the original 30. Eighteen of the 22 outcomes fall within the frozen 17-package panel. The targeted search supports feasibility and cannot estimate the natural failure rate. [Counts by scope](../data/round3/counts.csv) |

## November 22 checkpoint — wider advisories and retained CI logs

**November 22, 2026.** This round verified **7 successful updates and 3 failed updates** in the projects’ own CI. The ten verified revision comparisons span eight repositories. Four further upstream cases remain inconclusive. A separate contributor-fork workflow supplied one more test-harness failure. [Recent-round report](recent_security_prs.md) · [Revision-level ledger](../data/recent_round/reviewed_paths.csv)

| Completed | Result |
| --- | --- |
| Expanded the advisory panel | Froze 17 additional npm package names covering 169 current advisories. Six additional historical findings met the pilot’s original checks, bringing the 2023 cohort to **39 candidates**. [Panel evidence](../data/recent_round/panel/README.md) |
| Searched recent security PRs | Screened 35 title hits from the original 30 projects. Inspected 13 dependency-update leads and pursued additional PRs with retained CI, including unmerged and superseded candidates. [Screen and receipts](../data/recent_round/screen/triage.csv) |
| Compared historical CI with the actual dependency changes | Verified 6 successes and 2 install failures within the new panel. A browserslist follow-up added one success and one install failure. org2html and Flightdeck each have a failed candidate and a passing alternative from the same parent. [Case counts](../data/recent_round/counts.csv) |
| Updated the feasibility decision | Both classes now have upstream evidence across projects. Ten verified recent outcomes are still below the 20-label pilot target, and all three verified upstream failures occurred during installation. [Evidence and limitations](recent_security_prs.md) |

## Historical cohort — the 2024 lockfile trace and controlled replays

**November 22, 2026.** We screened **30 public repositories**, reconstructed **20 usable snapshots**, and traced **428 root lockfile changes**. Four security-motivated 2024 pull requests had verifiable package changes. The surviving CI records could not establish whether they integrated successfully. Controlled replays supply separate evidence. [Repository inventory](../data/processed/repositories.csv) · [Reviewed historical attempts](../data/processed/remediation_attempts.csv)

## What changed since the five-repository trial

| Work completed | Result |
| --- | --- |
| Expanded the inventory | Preserved the original five and selected 25 additional projects before examining outcomes. Of 30, nine lacked a usable root manifest or lockfile. One more used lockfile v1 with incomplete peer-dependency evidence. The 20 primary graphs agreed with npm Arborist on 42,221 resolved edges. [Cohort](../data/audit/cohort.csv) · [Validation](../data/audit/graph_validation.csv) |
| Checked the same six historical advisories | 33 distinct snapshot/package/version/advisory instances across seven usable projects, up from 17 across three. These came from 85 affected installations. Twenty-three proposed fixes satisfied all recorded immediate-parent constraints and ten needed further investigation. [Affected versions](../data/processed/vulnerabilities.csv) · [Proposed paths](../data/processed/candidate_paths.csv) |
| Replaced title-only tracing with parent-to-commit comparisons | Examined every root lockfile change in the covered first-parent history of the seven affected repositories. Seventeen unique commits changed affected-copy counts, producing 23 commit/advisory observations, including 14 complete clearances, eight partial reductions and one increase. Of 33 frozen instances, 24 linked to reductions and 16 linked to a full clearance. [Changes](../data/processed/lockfile_transitions.csv) · [Trace method](lockfile_trace_method.md) |
| Investigated closed and unmerged attempts | The targeted package-title search covered all 30 projects. The broader failure search examined 489 closed, unmerged PR records and 25 revert-message hits across the seven affected projects. Eighteen PRs received a detailed review. Mocha #5071, absent from landed history, cleared affected semver versions. Its tough-cookie 2.5.0 installation survived the same audit fix. [Unmerged review](unmerged_outcome_review.md) |
| Counted actual security attempts without double-counting | Four distinct primary PR revision pairs cover seven frozen instances and five advisory-specific outcomes. Three PRs landed and one closed unmerged. All five historical integration labels remain UNKNOWN. Confirmation that an affected version was removed is retained as a separate field. [Historical labels](../data/processed/labels.csv) · [Instance links](../data/processed/attempt_instances.csv) |
| Replayed actual revision pairs | 15/15 selected 2024 pairs reached execution. Among those, **5 succeeded, 4 failed and 6 remained unknown** under the recorded environments. 9/15 selected cases yielded a reproducible binary outcome. A success requires advisory removal and passing install, build and test gates. A failure requires an attributable resolver, build or test failure against a working baseline. [Replay ledger](../data/processed/replay_ledger.csv) · [Replay protocol](../experiments/replay_cases/EXPANDED.md) |
| Verified a historical failure outside the main window | In February 2026, Mocha's bulk audit fix upgraded transitive form-data 3.0.1 → 3.0.4. Only the lockfile differed from the passing comparison baseline. The candidate failed its TypeScript build with two dependency-type errors. A later override repaired compilation. This is one failure of the combined update. A separate search over 406 closed, unmerged Dependabot records and additional cross-references provided the review context. [Baseline](https://github.com/mochajs/mocha/actions/runs/21754392594) · [Failed candidate](https://github.com/mochajs/mocha/actions/runs/21756237471/job/62767715021) · [Repair](https://github.com/mochajs/mocha/actions/runs/21786129430/job/63611864152) · [Evidence bundle](../data/supplemental/failure_search/README.md) |

## What lockfile tracing found

| Repository | Frozen instances | Lockfile changes examined | Distinct commits changing affected copies |
| --- | ---: | ---: | ---: |
| actions/checkout | 5 | 15 | 3 |
| jquery/jquery | 5 | 16 | 2 |
| axios/axios | 7 | 25 | 1 |
| processing/p5.js | 6 | 22 | 1 |
| highlightjs/highlight.js | 3 | 4 | 2 |
| swagger-api/swagger-ui | 1 | 312 | 1 |
| mochajs/mocha | 6 | 34 | 7 |
| **Total** | **33** | **428** | **17** |

Six projects have complete 2024 first-parent coverage. The frozen p5.js commit sat on a side branch that reached the default branch on January 26. The trace covers the next 22 changes. Continuity with the sampled installation could not be verified, so the 24 linked baseline instances exclude its later minimist clearance. Swagger UI contributes 312/428 changes, so counts of edits are highly concentrated. Thirteen other usable repositories had zero qualifying observations under this six-advisory panel. [Coverage by project](../data/audit/lockfile_history_coverage.csv)

jQuery replaced the parent test package with a fork to address security reports, removing minimist 0.0.8. Highlight.js updated its development dependencies and cleared tough-cookie through a maintenance commit. Only the jQuery change documents security motivation. Distinct candidate and landed SHAs are recorded where GitHub rewrote the commit. [jQuery PR](https://github.com/jquery/jquery/pull/5559) · [Highlight.js commit](https://github.com/highlightjs/highlight.js/commit/221b049e0b9bdec67cbc59a8e13aaaa3505bdf0f)

## Verification outcomes

The jQuery #5559 replay used the landed commit. It has the same baseline, changed files and manifest and lockfile contents as the original PR head. Both builds and the Promises/A+ contract suite passed, and the affected minimist version disappeared. The full browser suite could not obtain its driver. Both revision IDs are preserved. [PR evidence](../data/raw/github/unmerged-panel/jquery/jquery/5559/)

Both Highlight.js upgrades installed, built and preserved every previously passing named test. There were 1,557 baseline tests for the tough-cookie change and 1,567 for semver. The checkout group update preserved all 76 previously passing tests. The two earlier checkout security replays each preserved 75 tests. One supplemental unmerged checkout candidate from July 2023 also passed all 68 baseline tests, despite later closure. That supplemental replay is outside all 2024 totals. [Replay evidence](../data/processed/replay_ledger.csv)

| 2024 case | Documented purpose | Advisory | Controlled remediation outcome | Evidence |
| --- | --- | --- | --- | --- |
| actions/checkout #1643 | Security-motivated | GHSA-j8xg-fqg3-53r7 | SUCCESS | [Run evidence](../experiments/results/actions-checkout-1643/20261122T155246742565Z) |
| actions/checkout #1406 | Security-motivated | GHSA-72xf-g2v4-qvf3 | SUCCESS | [Run evidence](../experiments/results/actions-checkout-1406/20261122T155500052358Z) |
| jquery/jquery 559bc5ac5 | Security-motivated | GHSA-xvch-5gv4-984h | UNKNOWN | [Run evidence](../experiments/results/lockfile-replays/jquery-559bc5a/20261122T164535030109Z) |
| highlightjs/highlight.js 221b049e0 | Security-relevant change | GHSA-72xf-g2v4-qvf3 | SUCCESS | [Run evidence](../experiments/results/lockfile-replays/highlight-221b049/20261122T160959192987Z) |
| highlightjs/highlight.js #4185 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | SUCCESS | [Run evidence](../experiments/results/lockfile-replays/highlight-40883e1/20261122T161122837666Z) |
| actions/checkout #1703 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | SUCCESS | [Run evidence](../experiments/results/lockfile-replays/checkout-1703/20261122T161325352338Z) |
| actions/checkout #1698 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | FAILURE | [Run evidence](../data/audit/replay_reviews/checkout-1698.md) |
| actions/checkout #1699 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | FAILURE | [Run evidence](../data/audit/replay_reviews/checkout-1699.md) |
| actions/checkout #1700 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | FAILURE | [Run evidence](../data/audit/replay_reviews/checkout-1700.md) |
| actions/checkout #1702 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | FAILURE | [Run evidence](../data/audit/replay_reviews/checkout-1702.md) |
| axios/axios #6238 | Security-relevant change | GHSA-j8xg-fqg3-53r7 | UNKNOWN | [Run evidence](../experiments/results/lockfile-replays/axios-6238/20261122T162356991010Z) |
| swagger-api/swagger-ui #9470 | Security-relevant change | GHSA-c2qf-rxjj-qqgw | UNKNOWN | [Run evidence](../experiments/results/lockfile-replays/swagger-9470/20261122T163308351967Z) |
| mochajs/mocha #5175 | Security-relevant change | GHSA-j8xg-fqg3-53r7 | UNKNOWN | [Run evidence](../experiments/results/lockfile-replays/mocha-5175/20261122T163820693502Z) |
| mochajs/mocha #5071 | Security-motivated | GHSA-c2qf-rxjj-qqgw | UNKNOWN | [Run evidence](../experiments/results/lockfile-replays/mocha-5071/20261122T162227192863Z) |
| jquery/jquery dfc693ea2 | Security-relevant change | GHSA-j8xg-fqg3-53r7 | UNKNOWN | [Run evidence](../experiments/results/lockfile-replays/jquery-dfc693e/20261122T162117218783Z) |

Checkout #1698, #1699 and #1702 each failed npm dependency resolution after its exact baseline passed. The conflicts involved ESLint or its TypeScript plugins. Each candidate also reduced the number of affected semver installations while leaving some in place. Checkout #1700 installed and built, but its upgraded Jest runner crashed during initialization in all seven unchanged suites. Its baseline passed 76 named tests. The candidate exited before executing any assertions. [Jest runner evidence](../data/audit/replay_reviews/checkout-1700.md)

The grouped replacement, #1703, cleared the remaining affected versions and passed the build and tests. These related updates share maintainers and baseline revisions. Their outcomes cannot be treated as independent samples. [Paired resolver checks](../data/audit/peer_preflight/paired.csv) · [Maintainer account](https://github.com/actions/checkout/pull/1703)

We selected these unmerged updates for replay because the maintainers reported CI failures in the group. Of 4 replayed 2024 changes with documented security intent, 2 succeeded, 0 failed and 2 remained unknown. The Mocha failure in 2026 was verified from historical CI. [Denominators](../data/processed/yield.csv) · [Failure adjudications](../data/audit/replay_failure_reviews.csv)

Mocha #5071 also produced a reproducible lint regression within the security-intent subset. Its baseline passed the Markdown linter. After the update, the same command reported 190 diagnostics on eight unchanged files. The baseline subsequently failed its full test command because ChromeHeadless was unavailable. The lint regression is recorded as a specific gate result and the overall controlled label remains UNKNOWN. [Mocha lint comparison](../data/audit/replay_reviews/mocha-5071.md)

Some full replays depend on services or binaries outside the pinned Node image. Axios tests attempted to contact postman-echo.com. Swagger UI attempted to download Cypress during installation. One jQuery baseline required Playwright browsers, and the Mocha #5175 baseline could not install jpegtran-bin offline. These failures prevent a clean baseline comparison. [Per-case evidence paths](../data/processed/replay_ledger.csv)

## Feasibility decision at the 2024 checkpoint

**Continue data collection before training a model.** The repository threshold is met (20 usable), and both successful and failed upgrades can be verified with suitable evidence. For the fixed six-advisory cohort, the pilot found 33 of the targeted 50 candidate instances, 4 of the targeted 30 distinct intentional attempts, and 0 of the targeted 20 historical binary labels. The primary controlled successes come from checkout and Highlight.js. The controlled failures cluster in one checkout update series. The 2024 controlled labels and the 2026 supplemental failure have different selection and verification procedures. They cannot establish the prevalence of failure in the original cohort.

The subsequent round widened the advisory panel and inspected recent baseline and candidate CI logs. Preserve project-level and temporal separation if there are enough independent projects and verified failures to fit a model. [Master dataset](../data/processed/master_dataset.csv) · [Rebuild instructions](../README.md) · [Original checkpoint](starter_summary.md)
