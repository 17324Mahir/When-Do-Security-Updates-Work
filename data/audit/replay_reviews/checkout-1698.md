# Controlled evidence review for checkout #1698

Baseline `0ad4b8fadaa221de15dcec353f45205ec38ea70b` and candidate `2fac568c544d0fd0257d32a4c5d9a46b35245c7d` are an immediate parent and its child. GitHub lists two changed files, the root package manifest and its npm lockfile. The scripts and test sources are identical. Upgrades five declared packages. The locked eslint-plugin-github changes from 4.3.2 to 4.10.2, whose peer requirement for eslint is ^8.0.1. The project still declares eslint ^7.32.0 and locks 7.32.0. At the level of installed paths, 41 changed versions, 80 were added and 13 were removed. [Commit and file list](../../../data/raw/github/unmerged-panel/actions/checkout/1698/head/commit.json) · [Baseline lock](../../../data/raw/github/unmerged-panel/actions/checkout/1698/0ad4b8fadaa221de15dcec353f45205ec38ea70b/package-lock/package-lock.json) · [Candidate lock](../../../data/raw/github/unmerged-panel/actions/checkout/1698/2fac568c544d0fd0257d32a4c5d9a46b35245c7d/package-lock/package-lock.json)

The candidate lock still includes semver 6.3.0. The affected 7.3.5 and 7.3.8 installs were replaced with 7.6.0. This records incomplete clearance of GHSA-c2qf-rxjj-qqgw from the npm development tree. [Advisory](https://github.com/advisories/GHSA-c2qf-rxjj-qqgw)

The author of the combined update links this PR as one of five associated with CI build errors. Its individual archived PR checks page lists no jobs. The historical integration outcome remains UNKNOWN. [Combined update](https://github.com/actions/checkout/pull/1703) · [Archived PR checks](../../../data/raw/github/unmerged-panel/actions/checkout/1698/checks/page.html)

## First execution

The baseline npm processes were killed with exit 137. The candidate reported an unavailable offline eslint registry record after emitting peer warnings. This run supplies no causal integration failure. [Baseline log](../../../experiments/results/lockfile-replays/checkout-1698/20261122T161725536648Z/baseline.log) · [Candidate log](../../../experiments/results/lockfile-replays/checkout-1698/20261122T161725536648Z/candidate.log)

## Resolver preflight

With npm peer metadata available offline, the isolated npm 10.2.4 resolver dry run returned ERESOLVE on the exact candidate. The diagnostic identifies the incompatible peer range described above. A dry run exercises resolution without running package installation or project tests. [Command and exit](../../../data/audit/peer_preflight/checkout-1698/20261122T162843932484Z/result.json) · [Diagnostic](../../../data/audit/peer_preflight/checkout-1698/20261122T162843932484Z/output.log)

## Paired resolver adjudication

The baseline resolves. The candidate-only eslint-plugin-github upgrade requires eslint ^8.0.1 while the project pins the 7.x range and locks 7.32.0. Offline npm 10.2.4 reproduced ERESOLVE. The candidate failed a necessary integration gate. Installation, compilation and assertions require separate execution evidence. Individual security intent remains unestablished. The two arms used identical pinned images, npm flags and peer metadata. Both input file hashes and the per-arm log hash are recorded. [Baseline receipt](../../../data/audit/peer_preflight/baseline-0ad4b8fadaa2/20261122T163002156131Z/result.json) · [Baseline output](../../../data/audit/peer_preflight/baseline-0ad4b8fadaa2/20261122T163002156131Z/output.log) · [Candidate receipt](../../../data/audit/peer_preflight/checkout-1698/20261122T163011083689Z/result.json) · [Candidate output](../../../data/audit/peer_preflight/checkout-1698/20261122T163011083689Z/output.log)

## Full-project replay

The exact parent installed and built successfully, then passed all 76 named tests across seven suites. Both candidate installation modes, ordinary npm ci and its lifecycle-disabled retry, stopped at the same peer conflict with ERESOLVE. The full run independently confirms the resolver failure. Candidate build and tests were never reached. [Baseline log](../../../experiments/results/lockfile-replays/checkout-1698/20261122T162524375165Z/baseline.log) · [Candidate log](../../../experiments/results/lockfile-replays/checkout-1698/20261122T162524375165Z/candidate.log) · [Phase results](../../../experiments/results/lockfile-replays/checkout-1698/20261122T162524375165Z/phase_results.json)
