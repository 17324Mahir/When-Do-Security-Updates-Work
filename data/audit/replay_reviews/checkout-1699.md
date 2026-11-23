# Controlled evidence review for checkout #1699

Baseline `9839dc14a02ddc6b6995e69eb3ecb98132fc8b6b` and candidate `85c632ae163a07f9f72eca23058919fb2e913ec0` are an immediate parent and its child. GitHub lists two changed files, the root package manifest and its npm lockfile. The scripts and test sources are identical. Changes the eslint-plugin-jest declaration from ^25.7.0 to ^28.2.0. The new 28.2.0 release accepts an installed @typescript-eslint/eslint-plugin at ^6 or ^7. The project declares ^5.45.0 and locks 5.45.0. At the level of installed paths, 8 changed versions, 6 were added and 10 were removed. [Commit and file list](../../../data/raw/github/unmerged-panel/actions/checkout/1699/head/commit.json) · [Baseline lock](../../../data/raw/github/unmerged-panel/actions/checkout/1699/9839dc14a02ddc6b6995e69eb3ecb98132fc8b6b/package-lock/package-lock.json) · [Candidate lock](../../../data/raw/github/unmerged-panel/actions/checkout/1699/85c632ae163a07f9f72eca23058919fb2e913ec0/package-lock/package-lock.json)

The candidate lock still includes semver 6.3.0. The affected 7.3.5 and 7.3.8 installs were replaced with 7.6.0. This records incomplete clearance of GHSA-c2qf-rxjj-qqgw from the npm development tree. [Advisory](https://github.com/advisories/GHSA-c2qf-rxjj-qqgw)

The author of the combined update links this PR as one of five associated with CI build errors. Its individual archived PR checks page lists no jobs. The historical integration outcome remains UNKNOWN. [Combined update](https://github.com/actions/checkout/pull/1703) · [Archived PR checks](../../../data/raw/github/unmerged-panel/actions/checkout/1699/checks/page.html)

## First execution

The baseline install was killed with exit 137, while the no-scripts retry installed 770 packages. The candidate could not retrieve the @typescript-eslint/eslint-plugin registry record in offline mode. This run supplies no causal integration failure. [Baseline log](../../../experiments/results/lockfile-replays/checkout-1699/20261122T161835802555Z/baseline.log) · [Candidate log](../../../experiments/results/lockfile-replays/checkout-1699/20261122T161835802555Z/candidate.log)

## Resolver preflight

With npm peer metadata available offline, the isolated npm 10.2.4 resolver dry run returned ERESOLVE on the exact candidate. The diagnostic identifies the incompatible peer range described above. A dry run exercises resolution without running package installation or project tests. [Command and exit](../../../data/audit/peer_preflight/checkout-1699/20261122T162843933048Z/result.json) · [Diagnostic](../../../data/audit/peer_preflight/checkout-1699/20261122T162843933048Z/output.log)

## Paired resolver adjudication

The baseline resolves. The candidate eslint-plugin-jest 28.2.0 requires optional peer @typescript-eslint/eslint-plugin ^6 or ^7 when present. The project still installs 5.45.0. Offline npm 10.2.4 reproduced ERESOLVE. The candidate failed a necessary integration gate. Installation, compilation and assertions require separate execution evidence. Individual security intent remains unestablished. The two arms used identical pinned images, npm flags and peer metadata. Both input file hashes and the per-arm log hash are recorded. [Baseline receipt](../../../data/audit/peer_preflight/baseline-9839dc14a02d/20261122T163002154976Z/result.json) · [Baseline output](../../../data/audit/peer_preflight/baseline-9839dc14a02d/20261122T163002154976Z/output.log) · [Candidate receipt](../../../data/audit/peer_preflight/checkout-1699/20261122T163011084486Z/result.json) · [Candidate output](../../../data/audit/peer_preflight/checkout-1699/20261122T163011084486Z/output.log)

## Full-project replay

The exact parent installed and built successfully, then passed all 76 named tests across seven suites. Both candidate installation modes, ordinary npm ci and its lifecycle-disabled retry, stopped because eslint-plugin-jest 28.2.0 rejects the installed @typescript-eslint/eslint-plugin 5.45.0 peer. The full run independently confirms the ERESOLVE failure. Candidate build and tests were never reached. [Baseline log](../../../experiments/results/lockfile-replays/checkout-1699/20261122T163825468087Z/baseline.log) · [Candidate log](../../../experiments/results/lockfile-replays/checkout-1699/20261122T163825468087Z/candidate.log) · [Phase results](../../../experiments/results/lockfile-replays/checkout-1699/20261122T163825468087Z/phase_results.json)
