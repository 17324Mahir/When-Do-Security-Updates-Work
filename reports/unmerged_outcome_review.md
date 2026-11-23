# Historical outcome review

**A closed Mocha security PR added a remediation attempt that a default-branch lockfile history cannot capture.** The candidate fully cleared the sampled semver advisory and still installed an affected tough-cookie. The records do not establish that this candidate built or preserved the baseline tests. [PR 5071](https://github.com/mochajs/mocha/pull/5071) · [Maintainer’s follow-up audit](https://github.com/mochajs/mocha/issues/5070#issuecomment-1871418480) · [Per-advisory results](../data/processed/unmerged_advisory_attempts.csv)

## Search coverage

- Across 30 frozen repositories, 30 GitHub queries looked for each of the six panel package names in titles of unmerged PRs closed during 2024. All queries returned complete responses, for five distinct PRs. Two were checkout upgrades whose actual candidate commits dated to July 2023. One was an actions/cache upgrade in a project with no affected instance in the cohort. The other two concerned semver behavior in projects with no qualifying panel finding. [Search ledger](../data/audit/unmerged_panel_searches.csv) · [Five title hits](../data/audit/unmerged_panel_leads.csv)
- Across the seven repositories with a panel finding, a second search retrieved **489 closed, unmerged PRs** without a title filter and **25 GitHub-indexed commit messages matching “revert”** in 2024. Scanning title terms, the observed packages and parents, and security language in the first 4,000 characters of human-authored PR bodies retained 134 PR leads. All 25 revert hits were retained. The searches include bots, manual changes, and PRs opened before 2024. A PR's actual candidate date determines whether it belongs to the follow-up. [Source searches](../data/audit/failure_lead_searches.csv) · [Triage results](../data/audit/failure_leads.csv)
- Eighteen selected PRs received exact-revision and checks-page review. Each archived PR checks page listed no Actions jobs. Five of those PRs had successful base/head queries to all three REST endpoints; each of those responses returned zero check runs, commit statuses and workflow runs. Other endpoint results were unavailable or were outside the selected API scope. The per-PR table distinguishes unavailable results from returned zeros. [Reviewed set](../data/audit/pilot_pr_review_set.csv) · [Historical PR evidence](../data/audit/historical_pr_screen.csv)

## Three decisions that affect label yield

| Case | Lockfile and project evidence | Treatment |
| --- | --- | --- |
| Mocha #5071 | The February candidate merged the default-branch baseline into an unmerged security-fix branch. Nine Git parent links connect the sampled commit to that baseline. Three vulnerable semver versions were replaced. A vulnerable tough-cookie 4.1.2 became 4.1.3, while 2.5.0 remained. The security issue specifically names tough-cookie. The semver package change is independently established by the lockfiles; the issue also names the distinct package semver-regex. Contributors later chose a website overhaul. | One primary unmerged security attempt, two advisory-specific outcomes and four discovery-instance links. The historical integration label is UNKNOWN for both advisories. [PR](https://github.com/mochajs/mocha/pull/5071) · [Issue with audit evidence](https://github.com/mochajs/mocha/issues/5070) · [Ancestry proofs](../data/audit/candidate_pr_lineage.csv) |
| Checkout #1698 | A routine unmerged grouped update in April replaced two affected semver 7.x versions. Affected version 6.3.0 remained. Its exact baseline descends from the sampled commit, and is also the landed baseline of the separate PR #1703. Dependabot’s comment says the changes had ceased to be updatable. | Secondary observation of an incomplete advisory removal. Intent and CI records do not establish a failed security upgrade. [PR](https://github.com/actions/checkout/pull/1698) |
| Mocha #5069 and #5095 | Authors removed canvas and its ancestor in an effort to fix ARM installations. A maintainer later reverted that change and explicitly identified the omitted assetgraph-builder utility as necessary for the Netlify site build. The original landed change removed one affected semver copy while additional affected copies remained. #5175 later changed the site build before removing these packages again. | Documented dependency-related build break, retained as a comparison case. The original change addressed ARM installation and did not establish a security-remediation target. Excluded from binary remediation labels. [Original change](https://github.com/mochajs/mocha/pull/5069) · [Maintainer’s corrective PR](https://github.com/mochajs/mocha/pull/5095) · [Later redesign](https://github.com/mochajs/mocha/pull/5175) |

The before/after data for individual PRs uses the actual candidate SHA. The landed commit can differ, as with jQuery #5559. A missing job record does not establish that no job originally ran. Preserved coverage percentages, merge state and maintainer closure decisions provide insufficient evidence for an integration-success label. The external Coveralls links on four Mocha PRs returned HTTP 403 during collection. Their discussion preserved coverage summaries, without a recoverable job transcript. If an upgrade leaves an affected copy, its security-removal gate is 0. The protocol requires additional evidence of attributable resolver, build or test failure to assign an integration-failure label.

## Five individual updates and their combined fix

The author of checkout #1703 said several Dependabot updates failed CI with build errors, attributed most of the problems to updates that needed to land together, and described changes needed for some module usages. The author explicitly linked **all five** PRs below. Each component had one commit, each individual PR subsequently closed, and each archived checks page listed no Actions jobs. The collective report establishes that dependency updates caused CI build failures in this group. It gives no failing command, error message, or job-to-SHA mapping for individual components. The strict historical integration label for each individual remains UNKNOWN. [Author's report and five links](https://github.com/actions/checkout/pull/1703)

| Individual PR | Changed dependency | Observed security outcome in its exact candidate | Individual CI evidence |
| --- | --- | --- | --- |
| [1698](https://github.com/actions/checkout/pull/1698) | Minor npm group, five updates | Replaced semver 7.3.5 and 7.3.8 with 7.6.0. Affected 6.3.0 remained. | Linked by the author; exact base and head returned zero check runs, statuses and workflow runs. |
| [1699](https://github.com/actions/checkout/pull/1699) | eslint-plugin-jest 25.7.0 → 28.2.0 | Same two replacements, affected 6.3.0 remained. | Linked by the author; no jobs on archived checks page. |
| [1700](https://github.com/actions/checkout/pull/1700) | jest-circus 27.3.0 → 29.7.0 | Same two replacements, affected 6.3.0 remained. | Linked by the author; no jobs on archived checks page. |
| [1701](https://github.com/actions/checkout/pull/1701) | TypeScript 4.4.4 → 4.9.5 | No affected cohort version disappeared. | Linked by the author; no jobs on archived checks page. |
| [1702](https://github.com/actions/checkout/pull/1702) | @typescript-eslint/parser 5.45.0 → 6.21.0 | Same two replacements, affected 6.3.0 remained. | Linked by the author; no jobs on archived checks page. |

The grouped #1698 and the final #1703 share the same actual baseline, `0ad4b8fa`. PRs #1699 through #1702 instead branched from `9839dc14`. In the final #1703 PR head the installed versions were 6.3.1 and 7.6.0; the archived advisory's affected versions were gone. Only four of the five individual paths have a cohort instance change. These four appear as secondary component observations. Canonical attempt IDs and SHAs keep the five distinct candidates and the combined change separate. [Revision screen](../data/audit/historical_pr_screen.csv) · [Normalized unmerged changes](../data/processed/unmerged_advisory_attempts.csv)

## Reproduction

The searches cache the query URL, response timestamp and payload checksum. Rebuild the two source searches, per-PR table and normalized outcomes from the project root with the commands below. The cryptographic lineage verifier uses the saved Git commit-object chain when present. Building a new proof requires the bare Git cache populated by the lock-history collector. To recollect individual PRs, use the reviewed-set CSV with the collector’s repository and PR arguments. The optional `--ci` flag requests exact-SHA REST outcomes.

```sh
python3 -B scripts/search_unmerged_panel.py
python3 -B scripts/search_failure_leads.py
python3 -B scripts/review_pilot_prs.py --summarize
python3 -B scripts/verify_pr_lineage.py
python3 -B scripts/report_unmerged_attempts.py
```

The wider search includes author decisions, infrastructure migrations, incidental effects and out-of-window fixes. The reviewed 18 form a purposive evidence check, not a census of every unmerged lock-changing PR. Security intent among untouched leads, other branches and expired CI remains unmeasured.
