# Advisory matching and candidate upgrades

## Expanded cohort

The expansion retained the five starter projects and selected 25 further public JavaScript/TypeScript projects across CI tooling, applications, browser and server libraries, and development tools. The selection list was fixed before collecting expansion outcome evidence. This is a purposive sample of recognizable projects. Four of the 30 belong to the same GitHub organization. GitHub's current default branch determines the lineage, and the commit time cutoff is December 31, 2023 at 23:59:59 UTC. Earlier branch names are unknown. Every project has a recorded inclusion or exclusion and pinned source receipts. [Sampling frame](../data/audit/cohort.csv) · [Inventory](../data/processed/repositories.csv)

The starter used GitHub REST endpoints. The expansion used the public repository, date-filtered commit and workflow JSON pages, together with raw files at each commit SHA. The collector verifies the branch and cutoff returned by GitHub. Collection-time primary language is unknown in the expansion records. Etherpad's initially transcribed address returned 404 and was corrected to its official repository. The Eleventy URL resolves to the renamed repository 11ty/buildawesome. Both refer to the projects selected originally. [Etherpad](https://github.com/ether/etherpad) · [Eleventy repository](https://github.com/11ty/eleventy)

Of 30 repositories, 21 had a populated root npm lockfile. All 45,431 observed parent/child/declaration edge triples across these 21 agreed with npm Arborist 9.4.1. The primary analysis uses the 20 fully reconstructed v2/v3 snapshots. Video.js has a v1 lockfile with 3,210 observed edges and limited information about peer or optional declarations. It remains in the graph audit. Nine other repositories had no root npm lockfile at their sampled commit. The primary graphs contain 22,546 reachable package locations and 42,221 resolved edges. Their 151 missing optional declarations represent optional packages absent from the pinned lockfiles. [Graph summaries](../data/audit/graph_summary.csv) · [Independent comparison](../data/audit/graph_validation.csv) · [Missing declarations](../data/audit/graph_gaps.csv)

## Panel and dates

The starter run fixed six npm advisories before reading the dependency graphs. The packages were semver, minimist, glob-parent, json5, word-wrap and tough-cookie. Each package contributed one specified advisory. Selection covered common transitive packages with documented fixes published by 2023. A panel with this selection rule gives a bounded discovery count. Estimating overall vulnerability prevalence requires broader advisory coverage.

The historical source is GitHub's reviewed Advisory Database at commit `019001ef70a4bd8ef61468f54abfe23c1d42c84a` on September 30, 2023. It predates all four eligible snapshots. The original publication date, archived ranges, branch fixes, severity, CWE identifiers and CVSS vector come from that revision. The numerical CVSS score uses the archived vector and FIRST's CVSS v3.1 base equations. The November archive captured during setup is retained in raw evidence. The September revision supplies every processed row. [GitHub archive](https://github.com/github/advisory-database/tree/019001ef70a4bd8ef61468f54abfe23c1d42c84a) · [Source license, CC BY 4.0](https://github.com/github/advisory-database/blob/019001ef70a4bd8ef61468f54abfe23c1d42c84a/LICENSE.md) · [FIRST CVSS specification](https://www.first.org/cvss/v3.1/specification-document)

Current OSV entries provide a retrospective cross-check on that same GitHub advisory lineage. The npm registry supplies the UTC publication time for each branch fix. The matcher requires agreement that the installed version is affected and on the corresponding first fix. It also verifies that the advisory and fixed version were available by the date of the individual project commit. Current OSV changes and current registry metadata remain separate from historical feature fields. Every raw response has a URL, retrieval time and SHA-256 receipt. [OSV schema](https://ossf.github.io/osv-schema/) · [npm registry](https://registry.npmjs.org/)

## Counting findings

Only graph-reachable, registry-identified transitive locations qualify. A package that occupies several nested locations can occur at different versions in one lockfile. The observation key is the snapshot ID, advisory ID, package name and installed version. Each row retains all matching installation locations and a shortest observed dependency path. Development and production dependency paths both qualify for this pilot, which asks whether projects can still resolve, build and pass tests.

The five-repository starter yielded 17 instances from 47 affected installations. Across the expanded cohort, the matcher checked 324 registry-identified transitive installations of panel packages. Eighty-five satisfied the range and date rules, yielding 33 version-specific findings in 7 of 20 fully reconstructed repositories. Axios contributed seven, Mocha six, p5.js six, checkout five, jQuery five, highlight.js three and Swagger UI one. [Instance dataset](../data/processed/vulnerabilities.csv)

Nine other locations require review. Four installations of glob-parent 3.1.0 had conflicting ranges in the two sources (three in Axios and one in PDF.js). The 2023 advisory included earlier releases and the retrieved OSV record starts at 4.0.0. Five further locations are bundled inside npm in PDF.js, Marked and semantic-release. Their lock entries provide no independent registry URL or integrity value. The matcher also sends prerelease and nonstandard installed versions to review. [Review queue](../data/audit/advisory_match_review.csv) · [Archival GitHub record](https://github.com/github/advisory-database/blob/019001ef70a4bd8ef61468f54abfe23c1d42c84a/advisories/github-reviewed/2021/06/GHSA-ww39-953v-wcq6/GHSA-ww39-953v-wcq6.json) · [OSV record](https://osv.dev/vulnerability/GHSA-ww39-953v-wcq6)

## Parent constraints and proposed paths

One candidate per instance proposes the historical branch fix for all locations at that affected version. For every location, `parent_constraints` records the incoming graph edge ID, parent location, parent name and version, dependency type, declared range, and whether the proposed target satisfies the range. Another affected version of the same package and advisory may require its own candidate. A future security-outcome label requires checking all relevant copies in the upgraded snapshot.

The study used Node 26.13.0, npm 11.11.1 and the npm distribution's bundled node-semver 7.7.4. In the expanded cohort, 23 of 33 targets fit all observed incoming ranges. In ten cases at least one parent restricts the target. For example, jQuery's historical mkdirp 0.5.1 pins minimist 0.0.8, while the branch fix is 0.2.4. Those cases require investigating parent changes or another remediation path. The CSV preserves 109 edge decisions including 11 rejected ranges. Actual resolver and integration outcomes remain UNKNOWN until a historical attempt or replay provides separate evidence. [Candidate paths](../data/processed/candidate_paths.csv) · [node-semver 7.7.4](https://github.com/npm/node-semver/tree/v7.7.4)

## Rebuild

With the snapshot inventory and dependency graphs present, run these commands from the project root. The offline collector verifies cached raw checksums before rebuilding the advisory panel. For a new cache, omit `--offline`. The path step uses the installed npm distribution and checks its bundled semver version.

```sh
python3 scripts/collect_advisories.py --offline
python3 scripts/match_advisories.py
python3 scripts/propose_paths.py
```
