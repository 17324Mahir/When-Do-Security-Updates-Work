# Expanded npm advisory panel

The 17 additional package names were fixed before matching lockfiles in this round. Every published, active advisory in GitHub’s reviewed npm data for those names was eligible. Selection used the same common-package list for both editions, independently of PR outcomes. The original six advisories remain in their original dataset. [Package list and frozen editions](selection.json) · [Advisory counts by package](package_counts.csv)

| Edition applied to the same 20 project snapshots | Active advisories | Registry transitive locations checked | Distinct locations affected | Findings | Repositories with findings |
| --- | ---: | ---: | ---: | ---: | ---: |
| September 30, 2023 | 34 across 9 package names | 453 | 5 | 9 | 3 |
| November 22, 2026 cutoff, retrospective | 169 across 17 package names | 453 | 390 | 872 | 20 |

A finding represents one project snapshot, advisory, package and installed version. Multiple advisories can apply to the same deployed location. The scan includes development dependencies. The 20 graphs passed the original graph reconstruction and independent Arborist checks, and all 20 project revisions postdate the September archive. Twenty-six additional panel locations had no verifiable registry identity and enter the review table once per edition. [Per-project denominators](cohort_coverage.csv) · [Findings with locations and dependency paths](cohort_findings.csv) · [Coverage exclusions](review.csv)

**Six of the nine historical findings meet the original pilot’s agreement and fix-availability criteria.** Both archive editions identify the same affected version and the same branch fixes for these six, and npm had published at least one of those fixes by the project snapshot. The three discrepancies all concern Axios’s transitive tar 2.2.2. Later advisory revisions exclude that version. The six additional findings bring the original 33 to 39 across the same seven repositories. Each of the nine historical rows records the newer range decision alongside the historical result. [Six-advisory baseline](../../processed/vulnerabilities.csv) · [Historical and retrospective findings](cohort_findings.csv)

Of the 872 retrospective findings, 864 involve advisories published after the respective project commit. For the other eight, the modern edition supplies the version boundaries. A date filter on modern records can establish when the advisory was published. Proving which boundaries were publicly documented at the time requires an archive from that time. These counts measure vulnerability discovery in locked packages. Upgrade outcomes require separate evidence from the actual revision pair.

## Sources and matching

For each edition, the extractor scanned the complete `advisories/github-reviewed` subtree of the pinned GitHub Advisory Database commit. It reconstructed the Git blob and tree identifiers and verified the reviewed subtree against GitHub’s published tree hash. The September subtree contained 14,632 JSON records and the November subtree contained 38,021. The recent selection found 170 package/advisory records, including one withdrawn esbuild advisory that was excluded. The retained metadata includes the package, ID, publication and withdrawal dates, range events, fixed versions, source path and source-file hashes. GitHub publishes the database under CC BY 4.0. [September source tree](https://github.com/github/advisory-database/tree/019001ef70a4bd8ef61468f54abfe23c1d42c84a/advisories/github-reviewed) · [November source tree](https://github.com/github/advisory-database/tree/bda173c35a5294b231d0dfbb2f0b40176ee465a2/advisories/github-reviewed) · [Source license](https://github.com/github/advisory-database/blob/bda173c35a5294b231d0dfbb2f0b40176ee465a2/LICENSE.md)

All active range blocks in the two editions had an inclusive `introduced` event and an exclusive `fixed` event. A zero introduction includes every earlier stable release. The checker takes the union of applicable OSV intervals and explicitly enumerated affected versions. It keeps each matching branch’s fix and checks publication using npm’s frozen release timestamps. Historical rows test availability at the project commit. Retrospective rows test availability by the 2026 panel cutoff. Unsupported installed versions enter review. [OSV data format](https://ossf.github.io/osv-schema/) · [Historical metadata](historical.json) · [Recent metadata](recent.json) · [npm publication records](registry_times.json)

## Offline commands

Run from the project root. The single-version check and graph scan use Python 3. The independent verification also uses the original pilot environment’s npm-bundled node-semver 7.7.4. It checks evidence hashes and independently matches all 881 rows, including their locations and branch fixes, across 995 distinct version/comparator pairs. [Checker](../../../scripts/recent_panel.py) · [Evidence checksums](evidence.sha256)

```sh
python3 -B scripts/recent_panel.py check recent form-data 3.0.1 --ghsa GHSA-fjxv-7rqg-78g4
python3 -B scripts/recent_panel.py check historical minimatch 3.0.4
python3 -B scripts/recent_panel.py scan
python3 -B scripts/recent_panel.py verify
```

For a specific PR, add `--as-of` with the UTC PR-head timestamp to restrict the query to advisories published by then. Consult both revisions’ actual installed versions or reachable lockfile locations when assessing clearance. To reproduce the metadata extraction, download either pinned source archive to a temporary directory and run `python3 -B scripts/recent_panel.py extract EDITION ARCHIVE.tar.gz`. The collector checks the reviewed subtree hash before writing any extracted advisory metadata. [Pinned September archive](https://codeload.github.com/github/advisory-database/tar.gz/019001ef70a4bd8ef61468f54abfe23c1d42c84a) · [Pinned November archive](https://codeload.github.com/github/advisory-database/tar.gz/bda173c35a5294b231d0dfbb2f0b40176ee465a2)
