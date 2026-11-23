# Reproducing the npm remediation pilot

The study combines historical lockfile comparisons, controlled replays and checks of upstream CI. Each round uses its own sample and outcome definitions. The [work list](reports/pilot_summary.md) records the results.

## Public draft

Run `python3 -B -m unittest discover -s tests` to check the code and `python3 -B scripts/report_followup.py` to rebuild the 30-PR outcome table from the published case decisions. The public draft includes the reports, study protocols, tables, archived lockfiles and CI evidence. Some raw upstream pages and API responses remain in the local collection because they contain signed URLs or third-party exploit examples. The [archive manifest](data/archive-omissions.sha256) records their checksums. Offline replay of the original API queries that used those inputs requires the complete local collection.

## Prospective collection

The [prospective protocol and operating notes](data/prospective/README.md) describe hourly tracking across 75 repositories, beginning 23 November 2026. Each opening is screened without using CI status. The [current ledger](data/prospective/ledger.json) and [work list](reports/pilot_summary.md) show enrollment, evidence availability and reviewed outcomes.

## Outcome-independent follow-up

The [follow-up report and thesis decision](reports/followup_experiment.md) cover the first 30 eligible PRs in a frozen 75-repository frame. The [opening-revision sample](data/followup/sample.csv), [194 screening decisions](data/followup/screened_prefix.csv), [outcome ledger](data/followup/outcomes.csv) and [independent review](data/followup/independent_review.csv) document the experiment. Follow the [offline verification instructions](data/followup/README.md) to rebuild the results from the archived sources.

## Earlier verified-outcome milestone

The [November 23 outcome report](reports/round3_verified_outcomes.md) covers recent security PRs, including build and test regressions across projects. The [cumulative ledger](data/round3/verified_outcomes.csv) contains one row per verified upgrade revision, with the working parent, candidate and actual tested commit, paired upstream jobs, advisory and failing stage. The [work list](reports/pilot_summary.md) and [counts by scope](data/round3/counts.csv) track progress against the pilot targets.

Rebuild the case tables and cumulative ledger locally from the retained evidence. The previous checkpoint’s ledger is included.

```sh
python3 -B scripts/round3_successes.py
python3 -B scripts/round3_builds.py verify
python3 -B scripts/round3_paired.py --offline
python3 -B scripts/round3_regressions.py
python3 -B scripts/report_round3.py
python3 -B -m unittest discover -s tests
```

## November 22 checkpoint

The [recent CI report](reports/recent_security_prs.md) covers the expanded advisory panel and the August–November 2026 search. The [combined case ledger](data/recent_round/reviewed_paths.csv) links the baseline and candidate jobs. The [scope counts](data/recent_round/counts.csv) distinguish upstream CI, fork CI and cases outside the frozen panel.

Rebuild the recent tables from the archived evidence in this order. Fresh GitHub collection uses read-only public sources and, for console downloads, GitHub CLI with Actions read access. Optional historical replays have their own instructions.

```sh
python3 -B scripts/recent_panel.py scan
python3 -B scripts/recent_panel.py verify
python3 -B scripts/recent_pr_screen.py --offline
python3 -B scripts/recent_pr_triage.py --offline
python3 -B scripts/recent_successes.py
python3 -B scripts/recent_failures.py
python3 -B scripts/recent_jquery.py --offline
python3 -B scripts/recent_turbodocx.py --offline
python3 -B scripts/recent_org2html.py --offline
python3 -B data/recent_round/screen/failure_audit/verify.py
python3 -B scripts/report_recent_round.py
```

## Read the data

| Question | File |
| --- | --- |
| Which projects were selected and excluded? | [Inventory](data/processed/repositories.csv) and [exclusion log](data/audit/exclusions.csv) |
| Which dependency paths were present? | [Resolved edges](data/processed/dependency_graphs.csv), [graph gaps](data/audit/graph_gaps.csv) and [npm cross-check](data/audit/graph_validation.csv) |
| Which historical versions were affected? | [Advisories](data/processed/advisories.csv), [version-specific instances](data/processed/vulnerabilities.csv) and [disputed matches](data/audit/advisory_match_review.csv) |
| Would the proposed fixed versions fit their immediate parents’ ranges? | [Candidate paths](data/processed/candidate_paths.csv) and [method](reports/advisory_method.md) |
| Which changes did maintainers actually try? | [Reviewed attempts](data/processed/remediation_attempts.csv), [historical labels](data/processed/labels.csv) and [evidence index](data/audit/label_evidence.csv) |
| Which changes reached the default branch? | [Lockfile transitions](data/processed/lockfile_transitions.csv), [coverage](data/audit/lockfile_history_coverage.csv) and [trace method](reports/lockfile_trace_method.md) |
| Which unmerged changes were reviewed? | [PR evidence](data/audit/historical_pr_screen.csv), [unmerged advisory results](data/processed/unmerged_advisory_attempts.csv) and [review report](reports/unmerged_outcome_review.md) |
| What happened in the controlled experiments? | [All replay cases and adjudications](data/processed/replay_ledger.csv), [expanded replay instructions](experiments/replay_cases/EXPANDED.md) and [run logs](experiments/results/) |
| Which candidates failed npm's dependency check against a passing baseline? | [Paired baseline and candidate results](data/audit/peer_preflight/paired.csv) and [peer-conflict evidence](data/audit/replay_reviews/) |
| Which historical failure had sufficient evidence outside the 2024 cohort? | [Supplemental Mocha review](data/supplemental/failure_search/README.md) |
| How does this compare with previous work? | [Research comparison](reports/research_comparison.md) |

A PR can affect several advisory/package versions. [Attempt-instance links](data/processed/attempt_instances.csv) preserve the individual version-specific observations. Group by revision pair to count distinct attempted upgrades. A pipe separates multiple values in a compound historical upgrade. A blank target for a removed installation means the parent replacement dropped that affected dependency.

The [master dataset](data/processed/master_dataset.csv) contains one row per proposed or observed path. Filter its `source` field before analysis. A discovery `instance_id` identifies a sampled snapshot, advisory, package and affected version. An observed path keeps the sampled commit in `cohort_commit_sha`, its actual pre-upgrade revision in `commit_sha`, and the actual candidate revision in `attempt_commit`. The studied PR may adopt a different target from the first available fix. Join replay results by repository, PR and exact revisions. Keep their labels separate in the primary analysis.

## Rebuild the historical pilot

Run these commands in the project root. The collection scripts reuse the timestamped raw responses in this folder. The reference environment used Python 3.13.7, Node 26.13.0 and npm 11.11.1 for analysis. The pinned npm distribution provides node-semver 7.7.4 and Arborist 9.4.1. Replays use their own pinned container runtime.

```sh
python3 -B scripts/collect_repositories.py
python3 -B scripts/collect_advisories.py --offline
python3 -B scripts/reconstruct_graph.py
python3 -B scripts/verify_graphs.py
python3 -B scripts/match_advisories.py
python3 -B scripts/propose_paths.py
python3 -B scripts/trace_lockfile_history.py
python3 -B scripts/collect_pr_evidence.py actions/checkout 1643
python3 -B scripts/collect_pr_evidence.py actions/checkout 1406 --web-evidence
python3 -B scripts/review_pilot_prs.py --summarize
python3 -B scripts/verify_pr_lineage.py
python3 -B scripts/generate_labels.py
python3 -B experiments/replay_cases/replay_lock_change.py summarize
python3 -B scripts/verify_supplemental_failure.py
python3 -B scripts/calculate_yield.py
python3 -B -m unittest discover -s tests
```

The commands above rebuild the main analysis using the included PR archives and manual evidence reviews. Methods for collecting the PR search results are in the [unmerged evidence review](reports/unmerged_outcome_review.md). The former five-project progress list is in the [starter report](reports/starter_summary.md).

A fresh archive needs public network access. Omit `--offline` from the advisory collector in that case. The GitHub requests use public read-only endpoints. Requests that fail during collection are recorded under [data/audit](data/audit/). The web-evidence route for PR 1406 uses the commit and PR-checks pages because the anonymous REST quota ran out. The replay result table bundled here can be used to rebuild the yield report without rerunning any upstream project code.

## Evidence rules

- The discovery cohort uses each selected repository’s current default branch traced back to its most recent commit on or before December 31, 2023 UTC. Current branch names and language metadata describe collection time. Historical dependency and feature values come from the pinned files and advisory revision.
- The main tracing pass screens first-parent root lockfile revisions. A separate closed-PR search covers attempts that never reached the default branch. The starter title search used the observed package name in 2024 PR titles and commit messages, including merged commits from older PRs. Compare the parent and resulting lockfile for every commit hit. A title match, a passing unrelated check, and a merge each require additional evidence before they support an integration label. The [search ledger](data/audit/history_searches.csv), [returned hits](data/audit/history_leads.csv), and [before/after screen](data/audit/commit_screen.csv) record search coverage.
- The [reviewed upgrade index](data/audit/reviewed_upgrades.csv) records the manually verified PR-to-advisory links. The label generator rechecks the actual locks, the affected baseline and the version at the candidate SHA. Security removal refers to the reachable npm installation tree. Applicability to shipped bundles or deployed software requires separate evidence.
- A historical **1** requires removal, successful resolution, a passing applicable build, and comparable baseline and candidate tests that establish preservation. A historical **0** requires an evidenced install, build or test failure attributable to that upgrade. Other outcomes are **UNKNOWN**. For future reviews, enter a gate, value, artifact path and rationale in [the historical CI review ledger](data/audit/historical_ci_reviews.csv). For a negative label the attribution note must document the working baseline and the causal evidence, including why an unrelated CI failure was ruled out.
- A replay compares pinned revisions in disposable, resource-limited containers with networking disabled during execution. Per-run evidence records the image, commands, installed versions, builds, and baseline test identities. Environment retries count as one selected case. The research brief’s proposed full-pilot targets are 20 usable repositories, 50 candidate instances, 30 actual attempts, 20 verified binary outcomes with both classes represented, and 10 controlled replay cases.
