# Thesis recommendation for the supervisor

**Decision after completing the follow-up, November 23, 2026.** Select the empirical thesis. Keep predictive modeling as future work. From the first 30 eligible security PRs we verified 16 successes, zero failures and 14 inconclusive outcomes. The observation that no failure was verifiable cannot establish the true rate of failure. The sample missed both thresholds for expanding the prediction dataset. [Experiment and evidence](followup_experiment.md) · [Completed work list](pilot_summary.md)

**Recommendation before the follow-up.** Choose the empirical thesis topic and brief the supervisor now. The core question is whether a proposed fix removes a vulnerable transitive npm dependency while preserving the project's install, build and tests. Make prediction a second research question, conditional on obtaining enough independently sampled outcomes to evaluate it on unseen projects.

**Proposed title**

*When Do Security Updates Work? An Empirical Study of Vulnerable Transitive Dependencies in npm Projects.*

## Evidence for the decision

| Pilot question | Evidence |
| --- | --- |
| Can we find usable projects and replay updates? | Of 30 repositories screened, 20 provided usable dependency graphs. Fifteen historical revision pairs reached controlled replay, exceeding the target of ten. Nine yielded a verified outcome in the replay environment. [Pilot work list](pilot_summary.md) |
| Can we verify both outcomes in the project's own CI? | Recent PRs yielded 22 verified revision pairs from 20 distinct PRs across 16 repositories. Fourteen succeeded and eight failed. The failures cover four installs, one build and three tests. This meets the 20-label target and the preferred minimum of eight per class. [Outcome ledger](../data/round3/verified_outcomes.csv) |
| Can we collect enough examples by a repeatable sampling rule? | The historical cohort yielded 39 qualifying vulnerable instances against a target of 50. The original six-advisory study traced four intentional attempts, and the recent verified ledger covers 20 distinct PRs through several searches. The pilot has yet to demonstrate 30 distinct attempts in a single outcome-independent cohort. All eight recent failures came from projects beyond the original 30. [Historical findings](recent_security_prs.md) · [Recent counts by scope](../data/round3/counts.csv) |

IBM's SDK illustrates why the question matters. Its merged revision built and passed all 234 tests, yet the lockfile still included an affected minimatch bundled inside npm. Assessing remediation requires checking advisory clearance alongside project behavior. A TU Delft study already examined CI reproducibility across 2,777 npm update PRs. The proposed contribution should focus on transitive security fixes, including incomplete clearance and the stage and cause of integration failures. The novelty of a future predictor still needs comparison with existing work, including Dependabot's cross-project compatibility score. [IBM evidence](../data/round3/paired/README.md) · [TU Delft study](https://repository.tudelft.nl/record/uuid:fb6b7d99-5c60-454f-a499-0433a285a9d8) · [GitHub's compatibility score](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-security-updates#about-compatibility-scores)

## Original follow-up plan

1. Freeze the repository list, eligibility criteria and observation window before inspecting CI. Take the first 30 new, eligible security PRs in opening-time order across that list. Include open, closed and merged PRs. Use the first proposed security revision per PR and record later repairs separately. If the window yields fewer than 30, report the shortfall.
2. Apply the same rule to each attempt. Identify the prior affected transitive copy, check whether the candidate clears the advisory, and compare install, build and tests against the working parent. Keep every eligible PR in the denominator, including those with missing logs, a broken baseline or an inconclusive failure. Have a second reviewer independently label a sample and record disagreements.
3. Report how many attempts were verifiable, how many remained unknown and why, and how many different repositories contributed failures. As a proposed collection checkpoint, 20 verifiable attempts out of 30 and failures in at least three unrelated projects would justify collecting a larger prediction dataset. These are planning thresholds for discussion with the supervisor. A later predictive evaluation would need sufficient failures on held-out repositories, inputs available before CI, and a comparison against a simple baseline.

If verification is practical but failures remain rare, pursue the empirical thesis on remediation outcomes and failure modes. If even working baselines are rarely recoverable, narrow the primary endpoint to lockfile advisory clearance and successful installation, and retain build and test validation where the evidence permits.
