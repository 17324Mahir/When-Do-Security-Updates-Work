# Results for the 700-project paper dataset

The frozen frame contained 4,157 candidate security proposals from 2,909 owners. Screening stopped after rank 1,383, with 700 eligible proposals, 700 distinct public repositories and 700 distinct owner IDs. The search covered 14 network-related npm packages from 1 September through 21 November 2026 UTC. Of 168 package and time-period searches, 142 reported more than the 100 retained hits. These results describe this cohort. [Browse the case index](cases.csv) · [Release and archived evidence](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/tag/network-cohort-v1)

## Screening and scoped results

| Screening disposition | PRs |
| --- | ---: |
| Eligible | 700 |
| Excluded by the screening rules | 227 |
| Insufficient evidence for eligibility | 311 |
| Duplicate owner, repository or transaction | 145 |
| Total screened | 1,383 |

| Proposed lockfile result | Cases | Share of 700 |
| --- | ---: | ---: |
| All baseline-matched advisory ranges cleared in the recorded component | 665 | 95.0% |
| At least one affected copy remained | 35 | 5.0% |
| Unresolved clearance | 0 | 0.0% |

Among the 311 unresolved eligibility screenings, 198 had an edited security description, 43 had an unsupported lockfile format and 31 lacked the parent lockfile. These cases remain in the screening flow.

The pinned advisory edition was recorded on 21 November 2026. A range had to be published and active at the proposed commit. These counts describe versions in the proposed lockfile. Runtime reachability and deployment require separate evidence.

## Revision-specific continuous integration

| Public record returned | Cases |
| --- | ---: |
| Suite or status record on both exact commits | 619 |
| Parent only | 72 |
| Candidate only | 0 |
| Neither side had a returned suite or status | 9 |

The collector returned both commit lookups for all 700 cases. Detailed listings reached their cap in 514 cases. Some suites contain zero visible jobs. A concrete check run or individual legacy status was visible on both revisions in 426 of 700 cases. A post-collection check queried commit-wide totals for all 88 capped revision listings that showed no concrete record. The resulting paired count was 475 of 700. Even these records can describe automation outside the changed component. The deep sample consists of every tenth enrolled case. Among those 70 cases, the collector retained structural signals from at least one selected Actions job on both sides for 9, on the parent only for 3, on the candidate only for 1, and on neither side for 57. Revision-specific links identify the upstream lockfiles and jobs. Some full logs have expired. The release preserves the graph extracts, original file fingerprints, CI inventory and available log signals. Human judgments of integration, direct test execution and failure attribution await independent review. [CI summary](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/ci-status.json) · [Commit-total audit](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/ci-availability-summary.json) · [Independent review kit](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/review-kit-v1.zip)

## Concentration and validation

- Omitting the most frequent package, undici, left 594 cases. Of these, 565 (95.1%) cleared. The clearance proportion changed by +0.12 percentage points.
- Omitting the most frequent advisory, GHSA-4mjr-xmp4-gh2g, left 608 cases. Of these, 600 (98.7%) cleared. The clearance proportion changed by +3.68 percentage points.

Across the cohort, 14 packages and 151 distinct advisories contributed cases. A single proposal can match multiple advisories. There were 278 distinct package and version transitions under the recorded copy-version definition. The most common appeared in 46 projects. Each case has a different owner, repository, tree transition and lockfile transition. Of the 35 residual cases, 27 involved the same qs advisory, GHSA-4mjr-xmp4-gh2g. Shared advisories, package releases and project templates can still correlate results.

The verifier checked every eligible identity against the frozen order, each indexed graph fingerprint in 15 bundles and revision bindings for 700 paired CI inventories. It also re-fetched 14 original lockfiles for a prespecified source check. The reviewer download contains 70 neutral case folders. [Machine-readable validation](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/validation.json) · [Source and artifact fingerprints](source-provenance.json) · [Collector source](https://github.com/17324Mahir/When-Do-Security-Updates-Work/tree/47302b7925725f2b767fb2b09105529e5d28be97/paper/qpain2027)

## Package counts

| Named package | Eligible cases | Cleared | Residual | Unresolved |
| --- | ---: | ---: | ---: | ---: |
| undici | 106 | 100 | 6 | 0 |
| qs | 101 | 74 | 27 | 0 |
| http-proxy-middleware | 85 | 85 | 0 | 0 |
| ip-address | 79 | 79 | 0 | 0 |
| @fastify/busboy | 61 | 60 | 1 | 0 |
| body-parser | 53 | 53 | 0 | 0 |
| follow-redirects | 46 | 46 | 0 | 0 |
| ws | 35 | 35 | 0 | 0 |
| form-data | 34 | 34 | 0 | 0 |
| axios | 32 | 32 | 0 | 0 |
| http-cache-semantics | 31 | 30 | 1 | 0 |
| path-to-regexp | 25 | 25 | 0 | 0 |
| tough-cookie | 9 | 9 | 0 | 0 |
| cookie | 3 | 3 | 0 | 0 |
