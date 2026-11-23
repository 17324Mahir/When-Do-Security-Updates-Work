# Checkout replay peer metadata

The original offline npm 10.2.4 runs reached a registry metadata lookup for `eslint` in checkout #1698 and `@typescript-eslint/eslint-plugin` in #1699. A lockfile tarball cache alone cannot satisfy those lookups. The ESLint plugin also declares a peer constraint on `@typescript-eslint/parser`. The helper supplies all three package records to both revisions of checkout #1698, #1699, #1700 and #1702. [First missing eslint request](../results/lockfile-replays/checkout-1698/20261122T161725536648Z/candidate.log) · [First missing plugin request](../results/lockfile-replays/checkout-1699/20261122T161835802555Z/candidate.log) · [Parser peer declaration](../../data/raw/github/unmerged-panel/actions/checkout/1702/767e2edda0c5bd968a1eae23fe1764d2cbfc374f/package-lock/package-lock.json)

The source captures store compressed public npm registry responses, retrieval times and SHA-256 checksums. The helper retains versions whose registry publication time is at or before April 23, 2024, 17:04:36 UTC, the earliest candidate timestamp among these four PRs. Current dist-tags and deprecation flags are omitted because their historical values are unknown. The metadata projection is a retrospective reconstruction. Four alpha versions of each TypeScript-ESLint package arrived before the last of the four candidate commits. The examined stable peer ranges exclude those prereleases. [Raw responses](../../data/raw/npm/replay_peer_metadata/) · [Preparation code](peer_cache.py)

Using the same pinned Linux image and disabled networking, npm 10.2.4 retrieved all three exact versions by `npm view --offline`. Its pacote library also served install-format responses and resolved `eslint@^8.0.1` to 8.57.0, `@typescript-eslint/eslint-plugin@^7.0.0` to 7.7.1 and `@typescript-eslint/parser@^5.0.0` to 5.62.0. These checks validate that the metadata is usable in the replay environment. The project installation outcomes are recorded separately.

In a separate resolver preflight, both distinct baseline revisions passed `npm ci --offline --ignore-scripts --dry-run --no-audit --no-fund`. The candidates for #1698, #1699 and #1702 failed with explicit peer conflicts. The candidate for #1700 passed. All six checks used the same image, projections and command, with zero missing registry requests. The result files retain the precise inputs, hashes, diagnostic, command and output. This gate measures dependency resolution; actual installation, builds and tests require the paired project runs. [Paired resolver evidence](../../data/audit/peer_preflight/paired.csv) · [Preflight command implementation](peer_preflight.py)

To repeat the paired checks, run the following commands from the project root with the pinned Docker image available. Each execution preserves its raw logs in a new timestamped directory. The yield command rechecks the evidence before publishing the combined ledger.

```sh
peer_tmp=$(mktemp -d)
python3 -B experiments/replay_cases/peer_preflight.py "$peer_tmp"
python3 -B scripts/calculate_yield.py
```
