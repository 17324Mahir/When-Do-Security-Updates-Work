# Prospective study of new npm security pull requests

This study measures how often an independently selected security update clears the targeted vulnerable transitive dependency and preserves installation, build and tests for the affected package. It also measures whether recording evidence soon after opening reduces the gaps seen in the previous study.

## Enrollment and timing

Enrollment started on 23 November 2026 at 12:32:46 p.m. in Dhaka (06:32:46 UTC). The [frozen protocol](protocol.json) names the same 75 public repositories used in the retrospective follow-up. The project’s hourly Codex automation is **Track new npm security pull requests**. The protocol reuses the earlier study’s eligibility and outcome definitions. Its prospective start and ongoing enrollment apply here. The collector polls the repositories’ own PR connections in creation order and includes open, closed and merged proposals. Repository name and PR number break opening-time ties. An opening can be discovered after a laptop or GitHub outage. The first observation and the PR creation time are recorded separately.

The scan rereads a 24-hour overlap with the last complete pass. A partial pass saves available openings and leaves the complete cutoff in place. A longer interruption is caught up from that cutoff. Each repository and PR number enters the [ledger](ledger.json) once. The first 30 eligible openings are an interim checkpoint. Review earlier unresolved candidates before assigning ranks or estimating yield. Collection continues beyond the checkpoint. Historical examples and targeted cases do not enter this ledger.

## What to run

From the thesis project directory, run the collector using Python 3.11+ and an authenticated GitHub CLI with read access to the public data. The collector only reads upstream sources. Recurring runs depend on the local Codex scheduler having access to this workspace and GitHub.

```sh
python3 -B scripts/prospective_watch.py poll
python3 -B scripts/prospective_watch.py status
```

The first command discovers openings, archives evidence and refreshes the work list. The second rebuilds the ledger, status and work list from disk after reviews. Both take the same workspace lock. Inspect [status](status.json) and the referenced file in `polls/` for the actual completed coverage, timestamps, or failed queries. A new poll can retry an interrupted capture. Older unresolved cases are revisited daily after three days. External checks with no accessible console and expired logs remain documented evidence gaps.

## What a case contains

The directory `cases/OWNER/REPOSITORY/PR/` contains the following records.

| Evidence | Where to inspect it |
| --- | --- |
| PR creation and first observation, title, body, source refs and commits | `first_seen.json` |
| Opening pair, identity confidence, changed package paths, both sides of the lockfile and manifest | `opening.json`, `opening-evidence.json`, `objects/` |
| Contents of a particular lockfile | Find its side and original pathname in `opening.json → artifacts`. The `file` field points to the unmodified bytes. Git blob ID and SHA-256 allow independent verification. Added, removed, shared-workspace and nested lockfiles are tracked separately. |
| Upstream workflows, check runs, jobs, steps, revision or tree, URLs and API gaps | `ci/latest.json`, with prior observations in `ci/observations/` and source responses in `ci/metadata/` |
| Full job output | `ci/jobs/JOB_ID/console.gz` and `receipt.json`. Unavailable and pending jobs appear in the observation with their availability status. |
| Scope of the tests | `ci/latest.json → components` reports each changed package on parent and candidate. Job entries link the observed checkout and test command, script, runner path and result to line numbers in the saved console where identifiable. |
| Eligibility decision and outcome with supporting sources | `review.json` and reviewer-saved evidence in the case directory |

Files can move between the first observation and a later poll. Preserve the first observation. An opening event or corroborated original revision is needed before attributing results to the original proposal. A later repair may explain the initial failure and is recorded separately. For comparable evidence on a synthetic merge, establish the actual checkout and compare its tree with the recorded revision.

## Review rules

1. Screen proposals without using CI status. Require documented security intent at proposal time, an identifiable advisory published by then, and an affected **indirect** package reachable in the parent npm lockfile. Inspect bot creation logs or the original proposal for intent where needed. A generic dependency bump can enter the review queue. Preserve the relevant source and dependency path before marking eligibility. An update may be eligible even if it fails to clear the advisory.
2. For each named target, compare resolved versions and affected copies before and after, including duplicates and bundled copies within the claimed scope. Record full, partial, unresolved or absent clearance. For a shared workspace lockfile, identify the affected workspace or retain the ambiguity.
3. Inspect the original parent and candidate job consoles. Record checkout SHA or matching tree, install and build commands, actual test command and working directory, package script, lane/environment and test summary on each side. A root test can cover a workspace if its invocation and output prove that it exercised that workspace. Tests that ran only at the root of a separate project leave the nested package unverified. Where the automatic matcher cannot interpret the test runner, inspect the saved console and workflow. Follow reachable public external CI links and retain the job output or document access failure.
4. Record success only when the advisory cleared and the relevant install, applicable build and previously passing tests still pass. Record failure only for an attributable regression against a working comparable parent. CI colors and merge status alone are insufficient. Preserve the denominator when evidence is inconclusive. Keep cases with jobs still running pending. Revisit ambiguous cases when further evidence arrives.

Place a JSON object in `review.json` once there is evidence for a decision. Use `eligibility` equal to `eligible`, `excluded` or `unresolved`, a written `reason`, and `evidence` listing existing **case-relative files**. For an eligible case, add `advisory_ids`, `component`, `prior_transitive_path` and `intent_evidence`. Use `outcome` equal to `pending`, `inconclusive`, `success` or `failure`. Record `clearance` separately. For success or failure, supply `identity_evidence`, `parent_gates`, `candidate_gates` and `scope_evidence` with the pertinent files, job IDs, paths and line numbers. A success requires `clearance: "cleared"`. A failure also requires `failure_attribution`. Keep supporting material locally so a second reviewer can reproduce the decision. Preserve previous signed-off decisions when amending a review.

## Validation at launch

Two pre-launch PRs exercise the same public evidence readers. Both have their own artifacts outside the enrollment directory.

| Historical control | Live evidence recovered | What the check established |
| --- | --- | --- |
| [Octokit request.js #842](rehearsal/octokit-request-js-842/receipt.json) | Parent and candidate lockfiles and both job consoles | Both jobs exercised the changed root package with 100 passing tests and two skipped on each side. The candidate checkout matched by Git tree. |
| [Octokit rest.js #644](rehearsal/octokit-rest-js-644/receipt.json) | Both documentation lockfiles and the candidate job console. The parent returned HTTP 410. | The 73 passing candidate tests exercised the root package. The separate, changed documentation package lacked matching evidence. |

Run `python3 -B -m unittest discover -s tests` for the collector regressions, including first-observation preservation, partial-poll recovery, workspace scope, exact checkouts, pending jobs and expired logs.

## Interim analysis

At the first 30 eligible openings, report clearance, both-revision log availability, component-specific test coverage, verified outcomes, inconclusive reasons, and failures by stage and independent repository. Compare verification yield descriptively with the retrospective 16 of 30. Account for review delays, shared repositories, backports, missing evidence and different opening periods. Prediction remains future work.
