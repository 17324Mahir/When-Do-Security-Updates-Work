# Five verified security upgrades

These five pull requests merged between September 30 and November 5, 2026. Each landed revision changed only the root npm lockfile or the lockfile and root manifest. The observed install, build and tests passed on both the default-branch first parent and the landed commit. The recorded PR-head SHA is separate. Each row clears its named, already published advisory across every reachable installed copy of the target package.

| Project and update | Recorded output on both revisions |
| --- | --- |
| [Swagger UI #11074](https://github.com/swagger-api/swagger-ui/pull/11074), brace-expansion | The build job ran npm ci and webpack. Jest reported 866 passing unit tests, 12 skipped and three passing artifact tests. |
| [Mozilla PDF.js #22054](https://github.com/mozilla/pdf.js/pull/22054), brace-expansion | The Node 24 job installed from the lockfile and built the generic legacy viewer. The CLI runner reported 1,623 specs, zero failures and 55 pending specs. |
| [Swagger Editor #5925](https://github.com/swagger-api/swagger-editor/pull/5925), undici | The workflow installed, built the app and passed two unit tests and 61 end-to-end tests. |
| [p5.js #9376](https://github.com/processing/p5.js/pull/9376), minimatch through its parent glob | A distribution job ran the library's rolldown build. The Chrome job reported 2,688 tests passed, 10 skipped and 202 marked todo. Both workflows checked out the same SHA for each arm. |
| [ApiDOM #5291](https://github.com/swagger-api/apidom/pull/5291), undici override | Lerna built the ES target for 47 projects. The test job completed the test target for 48 projects and 94 prerequisite tasks. |

The first four cases have the original Dependabot updater console identifying the security job and the versions submitted. The ApiDOM author explicitly linked Dependabot security alert 323. The alert's private contents were not used. Exact npm graph and panel records establish removal of the selected advisory. The five rows represent five PR/revision comparisons, including three projects in the original cohort. Counts of successful tasks describe the named workflows on those SHAs.

## Reproduction

Run `python3 scripts/round3_successes.py` from the project root. It verifies public GitHub receipts, exact lockfile and manifest sources, advisory ranges known at merge, all target package locations, job steps, workflow identity and exact checked-out SHAs. It also requires unchanged package scripts and matching CI definitions. The result is `data/round3/successes/reviews.csv`. Each row includes both sides' public CI URLs, the PR-head and landed SHAs, the security-intent evidence, the dependency path and the number of affected installed copies.

Under each case, `consoles/<job_id>/excerpt.txt` stores unchanged original lines of authenticated public job output. Each receipt records their original line numbers and the byte lengths and SHA-256 of both the complete console and excerpt. There are 14 paired CI job consoles and four updater consoles. To validate independent full downloads, save the unmodified output of `gh api --allow-escape-sequences repos/OWNER/REPO/actions/jobs/JOB_ID/logs` as `JOB_ID.log`, then pass `--full-logs <directory>` to the verifier. The default verification uses cached sources regardless of GitHub's retention period.

The discovery directory archives the exact GitHub search queries and result pages. The cases directory also retains screened public candidates. Only the five rows in the review table satisfy this report's criteria. For example, actions/add-to-project #864 retained an affected brace-expansion 5.0.7 copy, and the inspected Linux job on microsoft/vscode-js-debug #2426 ran TypeScript with `--noEmit` without executing its standalone build. The targeted search focuses on evidence availability and does not establish a population-wide success rate.
