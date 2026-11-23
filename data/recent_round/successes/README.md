# Recent transitive security updates with paired CI

Five merged Dependabot security updates across five repositories have preserved console evidence from September 30 through November 19, 2026. Two have successful whole workflows on both revisions. In two further cases the baseline passed install, build and tests, then failed the high-severity npm audit. One further project ran install and tests without a separate build.

| PR | Target in the root lockfile | Evidence on both the first parent and the landed commit |
| --- | --- | --- |
| [Swagger UI #11100](https://github.com/swagger-api/swagger-ui/pull/11100) | follow-redirects 1.16.0 → 1.16.1 | npm ci, 894 unit tests passed and 12 skipped, six successful webpack compilations and three passing artifact tests. Both workflow runs passed. |
| [Mozilla PDF.js #22432](https://github.com/mozilla/pdf.js/pull/22432) | follow-redirects 1.16.1 → 1.16.2 | Node 24 npm ci, eight successful webpack compilations, four external specs with zero failures and 1,809 CLI specs with zero failures and 82 pending. Both workflow runs passed. |
| [Dependency Review Action #1162](https://github.com/actions/dependency-review-action/pull/1162) | undici 6.28.0 → 6.29.0 | npm ci with lifecycle scripts disabled, then Jest passed 198 of 198 tests. Its dedicated TypeScript build has no execution evidence in this workflow. |
| [Setup Java #1274](https://github.com/actions/setup-java/pull/1274) | undici 6.28.0 → 6.29.0 | npm ci with lifecycle scripts disabled, two ncc compilations and 1,523 passing tests. Only the baseline audit step failed. The landed audit reported zero vulnerabilities. The lockfile also upgraded brace-expansion from 5.0.9 to 5.0.12. |
| [Setup Python #1379](https://github.com/actions/setup-python/pull/1379) | undici 6.29.0 → 6.29.1 | npm ci with lifecycle scripts disabled, two ncc compilations and 249 passing tests. Only the baseline audit step failed. The landed high-severity audit passed with 20 lower-severity findings. |

## Case selection and unit of observation

The four saved GitHub issue searches cover merged PRs between August 24 and November 22, 2026. Each returned its first 60 results sorted by update time. The original-project search and the GitHub Actions organization search produced the five selected cases. Two further searches located broader leads. The searches overlap. We selected PRs with a named panel dependency, public historical lockfiles and paired CI suitable for inspection. These outcomes establish evidence availability. Project-wide prevalence requires a prespecified sampling frame and review of its denominator.

Each row in `reviews.csv` is a repository, PR, first-parent, landed-revision and selected advisory comparison. Raw records under `cases/` identify PR-head and original-parent SHAs separately. Every selected CI console reports checking out the exact first parent or landed commit from a default-branch push. Dependabot's own separate console records a security update job, submission of the named dependency, and creation with the observed old and new versions.

The verifier reconstructs both npm graphs, confirms that every named locked copy is reachable and transitive, compares the two package manifests and CI definitions, and tests the selected ranges from OSV. Each advisory had reached OSV by the merge. The actual update jobs for Swagger UI and Dependency Review Action started before the corresponding OSV database publication timestamp. Their original bot logs independently document the security trigger at that time.

The two green workflow pairs and the install/test-only case changed only the root lockfile. Setup Java and Setup Python also refreshed distribution bundles and license records. Their complete changed-file lists omit source tests and workflows. Both executed the same shared workflow SHA on each side of their respective comparison. Published distribution code and the acquired npm graph can include several version changes, so a passing whole-project audit does not identify one unique responsible package. Each row reports removal of the named advisory only.

## Evidence and reproduction

Run `python3 scripts/recent_successes.py` from the project root to rebuild `reviews.csv` using cached files. Each review row includes both public job URLs and its evidence directory. For the three projects whose source change was lockfile-only, before and landed definitions are byte-identical. The two reusable-workflow cases additionally pin and compare the called workflow revision.

Each `console-<id>/excerpt.txt` contains original lines selected from a downloaded historical console. Its receipt supplies line numbers, SHA-256 and size of the complete decoded UTF-8 text, and SHA-256 and size of the stored excerpt. Fifteen consoles support the five rows. Two additional console excerpts preserve Mozilla's type-test jobs. Unrelated console text, including temporary signed URLs, is omitted from the saved excerpts. The API run records and job steps provide revision, trigger, identity and step conclusion. The separate console excerpts provide the commands, build output and test counts.

To check fresh full console copies, put GitHub's decoded UTF-8 text for the three reviewed jobs per PR (updater, baseline, landed) in a directory as `<jobID>.txt` and run `python3 scripts/recent_successes.py --full-logs /path/to/directory`. This checks the full digests, re-extracts the saved lines at their original line numbers and compares the bytes. GitHub controls log retention and access. The cached check continues to work after upstream log expiry.
