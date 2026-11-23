# Recent npm security PRs with retained CI logs

**November 22, 2026.** We verified seven successful upgrades and three failed upgrades using the projects’ own CI. The seven successes span seven repositories. The three failures span three repositories. In org2html and Flightdeck, a failed candidate and a successful alternative share the same parent commit. The ten verified outcomes span eight repositories in total. [Revision-level ledger](../data/recent_round/reviewed_paths.csv) · [Counts by scope](../data/recent_round/counts.csv)

## Work completed

| Work | Result |
| --- | --- |
| Broadened advisory coverage | Froze 17 additional npm package names before inspecting outcomes. The November 2026 GitHub Advisory Database snapshot contained 169 active reviewed advisories on those packages. [Selection and package counts](../data/recent_round/panel/README.md) |
| Rechecked the original dependency graphs | The September 2023 edition contained 34 advisories for the additional packages. Six findings on the original snapshots passed the historical date, available-fix and range-agreement checks. This raises the historical candidate count from 33 to **39 across seven repositories**. Applying 2026 knowledge to those same graphs produced 872 findings. In 864 of them the advisory was published after the project snapshot. [Finding-level records](../data/recent_round/panel/cohort_findings.csv) |
| Screened the original 30 repositories | Searched PRs opened August 24 through November 22, 2026, using two title terms, “security” and “vulnerability”, without filtering on CI results. Twelve complete searches returned 35 distinct titles across 18 repositories. Thirteen titles indicated a dependency update. Eleven of those 13 changed the root npm lockfile. [Search receipts](../data/recent_round/screen/queries.csv) · [Triage](../data/recent_round/screen/triage.csv) |
| Followed leads beyond the title screen | Inspected Dependabot’s security-update records, grouped updates, failed intermediate revisions and documented repairs. These searches included projects outside the original 30. One out-of-panel browserslist PR was retained because it had two lockfile-only alternatives and complete CI. [Targeted discovery sources](../data/recent_round/screen/targeted_case_sources.json) · [Failure review](../data/recent_round/failures/README.md) |
| Verified CI and lockfile evidence | The detailed ledger contains 15 revision comparisons from 13 PRs across 12 projects. Fourteen comparisons used upstream CI. One additional comparison used a contributor fork’s qualification workflow. Screen-only exclusions have their own evidence records. [Ledger](../data/recent_round/reviewed_paths.csv) · [Screen exclusions](../data/recent_round/screen/failure_audit/README.md) |

The original systematic title screen and the targeted case searches have different denominators. The detailed ledger includes both, and some deliberately selected failure leads. Its class counts describe the cases reviewed. They do not estimate a population failure rate.

## What the logs establish

| Evidence set | Revision comparisons | Successful | Failed | Inconclusive |
| --- | ---: | ---: | ---: | ---: |
| Upstream CI, 17-package panel | 12 | 6 | 2 | 4 |
| Upstream CI, browserslist follow-up | 2 | 1 | 1 | 0 |
| **All upstream CI** | **14** | **7** | **3** | **4** |
| Additional contributor-fork CI | 1 | 0 | 1 | 0 |

A verified success required the relevant affected versions to disappear from the candidate lockfile and evidence of a comparable passing install, build and test suite. The comparisons use unchanged test sources or configurations with matching console results. Some reporters provide individual assertions, while others provide suite or file counts. A verified failure required an attributed install, build or test failure with an appropriate comparison. An installer can reject a candidate even when its lockfile records a patched version. The contributor-fork result has its own scope and an immediate passing repair. [Case definitions and linked jobs](../data/recent_round/reviewed_paths.csv)

### Three upstream failures

| Project and attempted remediation | Baseline, failed candidate and alternative |
| --- | --- |
| **org2html #21** updated transitive brace-expansion. | The passing baseline built and passed 780 tests. The proposed lockfile cleared the selected advisory but dropped esbuild entries required by Vite. Both the production build and Vitest jobs stopped at `npm ci`. Grouped PR #24 started from the same parent, restored a consistent lockfile, built and passed all 780 tests across 73 files. The checkout trees matched the candidate trees. [Failed install](https://github.com/Kyonax/org2html/actions/runs/39127799611/job/117676497266) · [Passing alternative](https://github.com/Kyonax/org2html/actions/runs/44784789232/job/136456636543) · [Revision records](../data/recent_round/org2html/outcomes.csv) |
| **TurboDocx #46** upgraded parent tools to address transitive dependency alerts, including lodash. | The candidate lockfile cleared the selected lodash advisory. An npm install could not find a resolvable `ignore@7.0.12` entry where it was required. The baseline passed, and restoring the original Git tree restored passing CI and the affected lodash version. Another candidate in this PR installed and built, then failed the community-package policy check because it used overrides. That candidate remains inconclusive under the install/build/test criteria. [Failed install](https://github.com/TurboDocx/n8n-nodes-turbodocx/actions/runs/38393877858/job/115284094955) · [Restored control](https://github.com/TurboDocx/n8n-nodes-turbodocx/actions/runs/38394526123/job/115286249602) · [Both candidates](../data/recent_round/turbodocx-46/outcomes.csv) |
| **Flightdeck #16** used `npm audit fix` to update transitive browserslist. | Two candidates changed only the web lockfile and both selected browserslist 4.29.5. The first failed under CI’s npm because esbuild entries were missing. Its sibling installed, passed the same 16-test file and built successfully. Both have the same green parent. This case contributes one failed path and one successful path outside the expanded package panel. [Failed install](https://github.com/nathanblatter/flightdeck/actions/runs/41923560448/job/126901970659) · [Passing sibling](https://github.com/nathanblatter/flightdeck/actions/runs/41924531221/job/126905317665) |

Each failure belongs to the submitted dependency change as a whole. The missing packages in the diagnostics explain why the submitted lockfile failed to install. They can differ from the package named in the security advisory.

### Other verified successes

- **Swagger UI #11100** and **Mozilla PDF.js #22432** each cleared a follow-redirects advisory through a lockfile-only change. Swagger UI passed 894 unit tests, compiled six webpack bundles and passed three artifact tests. PDF.js built the project and passed its external and CLI test suites on both sides. The original Dependabot updater logs confirm both were security updates. [Paired console evidence](../data/recent_round/successes/README.md)
- **jQuery #5926** cleared three brace-expansion advisories across three installed version branches in one grouped update. Both revisions installed and built. The Node job reported 872 passing contract tests in each of two runs. The browser job repeated both baseline pass counts, 1,189 and 1,190. These three advisory clearances count as one upgrade. [Advisories and versions](../data/recent_round/jquery-5926/advisories.csv) · [Browser job](https://github.com/jquery/jquery/actions/runs/43932679082/job/133528970944)
- **Setup Java #1274** and **Setup Python #1379** each updated transitive undici. Install, build and tests passed on both sides, including 1,523 tests for Java and 249 for Python. Each prior workflow failed its separate npm audit step. The candidate passed that step as well. [Baseline and landed jobs](../data/recent_round/successes/reviews.csv)

### Cases where a red or green status was insufficient

The four upstream unknowns in the detailed ledger were Dependency Review Action (standalone build unobserved), TurboDocx’s override candidate (project policy rejection), thinknimble (lint-toolchain crash), and JulineMart (an installer error with no matching historical control for that release workflow). Setup .NET supplied a further test-harness failure and passing repair in a contributor fork. The top-line counts use upstream CI. [Failure evidence](../data/recent_round/failures/README.md) · [Success and partial evidence](../data/recent_round/successes/README.md)

Other screened leads illustrate why commit identity matters. Mocha #6480 repeated a documentation-lint error seen against the same base with the old dependency. The VS Code #339010 browser job reported 34,198 passing tests, but its console showed a synthetic merge SHA. The Linux job available for the PR’s original parent only populated caches. Neither case yielded a comparable binary label. [Mocha control](../data/recent_round/screen/failure_audit/README.md) · [VS Code checkout evidence](../data/recent_round/azure/vscode-339010/review.md)

## Feasibility decision

**Continue prospective data collection and defer model training.** Retained upstream CI produced ten verified recent comparisons, and both outcome classes occur across independent repositories. The historical candidate count is 39 against the pilot target of 50. The recent study still falls below the target of 20 verified binary observations, and all three upstream failures occurred at installation. A subsequent status-independent sample with retrievable logs is needed to measure label yield and determine whether build and test regressions recur across projects. [Prior pilot checkpoint](pilot_summary.md) · [Rebuild instructions](../README.md)
