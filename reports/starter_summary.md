# Five-repository pilot progress

This dated checkpoint preserves the original counts. The [current progress report](pilot_summary.md) covers the expanded cohort. Links to processed tables open their latest version.

**November 22, 2026.** The pipeline found **17 vulnerable transitive dependency instances** and traced **two real upgrades**. The archived GitHub evidence establishes that both upgrades removed the affected package version from the npm development tree. Historical integration remains **UNKNOWN** for both. In a separate controlled experiment, both upgrades installed, built, and preserved all 75 baseline tests. [Historical evidence](../data/processed/labels.csv) · [Replay results](../data/processed/replay_results.csv)

## Work completed

| Work | Result |
| --- | --- |
| Selected five public JavaScript/TypeScript repositories | Used a convenience sample chosen without inspecting remediation outcomes. Selected the last commit on the sampled default branch by December 31, 2023 UTC. Four snapshots contained a root npm lockfile. ESLint’s root lockfile returned HTTP 404. [Inventory](../data/processed/repositories.csv) |
| Reconstructed and verified the dependency graphs | Recovered 4,011 reachable package locations, including 3,860 transitive-only locations. All 7,188 resolved edge triples matched npm Arborist. All 27 unresolved declarations were optional and absent from the lockfiles. [Graph validation](../data/audit/graph_validation.csv) |
| Matched historical versions against six advisories | Checked 74 eligible transitive installations of the six packages. Forty-seven affected installations collapsed to 17 distinct snapshot/advisory/package/version instances. Three further installations had conflicting historical and current ranges and went to review. [Instances](../data/processed/vulnerabilities.csv) · [Matching method](advisory_method.md) |
| Checked possible upgrade paths | Of 17 proposed branch fixes, 11 fit every recorded immediate-parent range. Six require investigating parent upgrades or another path. These are static checks on 63 parent constraints. [Candidate paths](../data/processed/candidate_paths.csv) |
| Traced historical attempts | Eight bounded searches produced one title hit and 24 commit hits. Twenty commits retained the same version distribution for the package. Two changed already-patched semver versions or their installation counts. The remaining two correspond to distinct security-relevant upgrades. The word-wrap PR and its merge commit count once. [Commit screen](../data/audit/commit_screen.csv) · [Attempt records](../data/processed/remediation_attempts.csv) |
| Ran two controlled replays | Both original and upgraded revisions installed offline, built, and passed all 75 named tests for each PR. Verified the installed package versions after installation. The runner, input hashes, commands, per-test results and logs are saved. [Protocol](../experiments/replay_cases/README.md) · [Run evidence](../experiments/results/) |
| Tested reproducibility and checked related work | Rebuilt all eight historical processed CSVs byte for byte from cache, verified 130 raw capture checksums, and passed six graph and labeling tests. Compared the proposed prediction target with six research and industry efforts. [Rebuild instructions](../README.md) · [Research comparison](research_comparison.md) |

## Repository results

| Repository | Historical commit | Graph | Vulnerable instances |
| --- | --- | --- | ---: |
| actions/checkout | b4ffde65f463 | Usable | 5 |
| actions/setup-node | d86ebcd40b3c | Usable | 0 |
| eslint/eslint | 2a8eea8e5847 | Root lockfile absent | N/A |
| jquery/jquery | c98597eaf5e1 | Usable | 5 |
| axios/axios | 1542719bc730 | Usable | 7 |

A zero means the six-advisory panel produced no qualifying match. This sample and panel cannot estimate the prevalence of vulnerabilities across npm. [Repository inventory](../data/processed/repositories.csv) · [Historical advisories](../data/processed/advisories.csv)

## What the two attempts establish

| Attempt | Verified change | Archived historical outcome | Controlled outcome |
| --- | --- | --- | --- |
| [actions/checkout #1406](https://github.com/actions/checkout/pull/1406) | tough-cookie 4.0.0 → 4.1.3 | The PR checks page lists no jobs. Per-commit API checks could not be collected within the anonymous quota. Integration UNKNOWN. | Both revisions resolved and built. All 75 baseline tests passed after the change. SUCCESS. |
| [actions/checkout #1643](https://github.com/actions/checkout/pull/1643) | word-wrap 1.2.3 → 1.2.5 | Base and head queries returned zero check runs, commit statuses and Actions runs. Integration UNKNOWN. | Both revisions resolved and built. All 75 baseline tests passed after the change. SUCCESS. |

Both final candidate commits descend from the sampled checkout commit. PR 1406 opened in July 2023 and the verified candidate was rebased and integrated in March 2024. PR 1643 adopted version 1.2.5, while the first patched version available at the discovery snapshot was 1.2.4. The differing target and revision are preserved. Both PRs changed only the lockfile for development dependencies. The evidence covers the npm build and test tree. Shipped bundle contents and production behavior were outside the experiment. [Reviewed inputs](../data/audit/reviewed_upgrades.csv) · [Master dataset](../data/processed/master_dataset.csv)

The first word-wrap replay used a slim image without Git. Nine tests failed on both sides. The repeat used a pinned Git-equipped image with Node 20.11.1 and npm 10.2.4. All seven test suites passed in both arms. The retry and its logs belong to the original case. [Initial inconclusive run](../experiments/results/actions-checkout-1643/20261122T155103498883Z/outcome.json) · [Completed run](../experiments/results/actions-checkout-1643/20261122T155246742565Z/outcome.json)

## Yield and decision

| Measure | Observed yield |
| --- | ---: |
| Usable repositories | 4/5 (80.0%) |
| Usable repositories with a finding in the panel | 3/4 (75.0%) |
| Instances with a traced attempt in this search | 2/17 (11.8%) |
| Verified historical integration labels among candidates | 0/17 (0.0%) |
| Verified historical integration labels among traced attempts | 0/2 (0.0%) |
| Unknown historical outcomes | 2/2 (100.0%) |
| Selected replay cases reproduced | 2/2 (100.0%) |
| Replay success / failure / unknown | 2 / 0 / 0 among 2 attempts |

**Continue the feasibility pilot. The full-thesis Go/No-Go decision remains open.** Static discovery and controlled verification worked. Historical label yield is the limiting result. Both replay positives came from the same repository, involve development dependencies and run the same project test suite. There are zero verified failures and no independent projects available for a meaningful class comparison. Model training is deferred. [Machine-readable yield](../data/processed/yield.csv)

**Next collection milestone.** Trace root-lockfile changes even when a commit message omits the transitive package. Sampled jQuery and checkout lockfiles already show semver moving from affected to patched versions between search hits. The current 2/17 measures a lower bound. Extend the inventory toward 20–30 repositories and pursue exact baseline/head CI or independent replay from additional projects, keeping unsuccessful and unknown attempts in the sampling frame. Reassess at 50–100 candidates and 10–20 replay cases, with a class and repository breakdown.
