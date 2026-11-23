# Supplemental search for failed upgrades

**One historical bulk remediation path meets the failure definition.** In February 2026, Mocha PR 5683 proposed an npm audit upgrade. The candidate's TypeScript build failed after the root lockfile changed. The same build passed on the comparison branch and again after the PR author changed the candidate to repair compilation. This observation is outside the main cohort's 2024 follow-up and its six-advisory panel. [Verified observation](verified_outcomes.csv) · [Mocha PR 5683](https://github.com/mochajs/mocha/pull/5683)

| Evidence | Observation |
| --- | --- |
| Project and revisions | Baseline `bbd0ace3a489fd562e9881c50532d6e18db7eadc` is the target branch commit merged into the candidate lineage. The audited intermediate candidate is `edb942d508633489ade1d71d774b68b2d3e61c04`. Their cumulative diff changes only the root lockfile. [Compare revisions](https://github.com/mochajs/mocha/compare/bbd0ace3a489fd562e9881c50532d6e18db7eadc...edb942d508633489ade1d71d774b68b2d3e61c04) |
| Security fix | The graph path is Mocha → karma-sauce-launcher → saucelabs → form-data. The sole installed version changes from affected 3.0.1 to patched 3.0.4. Both project graphs fully resolved. [Advisory](https://osv.dev/vulnerability/GHSA-fjxv-7rqg-78g4) |
| Baseline | GitHub's Mocha workflow on the exact baseline revision marks the one `tsc.script` job completed successfully. The browser-local matrix also passed. [Baseline workflow](https://github.com/mochajs/mocha/actions/runs/21754392594) |
| Candidate | GitHub's check-run record binds the failing `tsc / tsc` job to the candidate revision. TypeScript exited with code 2 and reported two missing minimatch type exports in @types/glob. The browser-local job failed as well. Its cause was not required for this label. [Candidate compilation](https://github.com/mochajs/mocha/actions/runs/21756237471/job/62767715021) |
| Repair | The next candidate commit, `ea21f1a25e28e558327898498d06c770deb49cf0`, changed package metadata, the lockfile and browser-test configuration. Its TypeScript check passed. The PR's final lint job failed. [Repair commit](https://github.com/mochajs/mocha/commit/ea21f1a25e28e558327898498d06c770deb49cf0) · [Restored compilation](https://github.com/mochajs/mocha/actions/runs/21786129430/job/63611864152) |

The failure belongs to one multi-package upgrade. The observed type errors concern @types/glob and minimatch. The evidence establishes that form-data was patched in the same change. It cannot assign the compilation failure to form-data individually. The archived public workflow identifies the candidate revision through GitHub's PR check data. This review did not execute the project locally. [Evidence bundle](reviews/mochajs/mocha/5683/)

## Search coverage

The supplemental search screened closed, unmerged Dependabot PRs with a failed status from January 1, 2025 through November 22, 2026. Eight queries covered all 30 selected projects. The query ledger and raw responses record 406 PRs. These include workflow tooling, direct dependency changes, unrelated check failures and grouped updates, so the 406 search results cannot support an npm upgrade failure rate. [Queries](queries.csv) · [Search results](leads.csv)

Three promising search hits received individual PR and CI review. Two further cases came from inspecting rollback and PR cross-references. Mocha 5683 was located through an earlier Mocha discussion. Its initial description included AI-generated claims, so the label rests on the public workflow evidence, the graph and the diff. The remaining four reviewed leads have an unknown outcome or fall outside the remediation target. [Review decisions](reviewed_candidates.csv)

From the project root, `python3 -B scripts/supplemental_failure_search.py` rebuilds the public PR index from cached responses. `python3 -B scripts/verify_supplemental_failure.py` checks the evidence hashes, revision relationships, graph, advisory range, changed file, matching baseline/candidate build and repair check before generating the supplemental outcome row.
