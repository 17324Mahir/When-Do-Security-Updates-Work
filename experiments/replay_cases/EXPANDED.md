# Replaying the expanded pilot

The [case list](../../data/audit/expanded_replay_cases.csv) records the repository, two full revision IDs, selected advisory, test adapter and selection rationale. It includes lockfile transitions from different projects, an unmerged security PR, and attempted updates nominated by the maintainers as a group with CI problems. This is a purposive sample for testing label availability. The mix of outcomes cannot estimate a general upgrade failure rate.

The unit of replay is a distinct revision pair. A commit that clears several advisories counts once in the replay ledger. The earlier [two checkout cases](README.md) are included in the [combined ledger](../../data/processed/replay_ledger.csv). The July 2023 unmerged checkout case has a separate supplemental scope. The independently documented February 2026 Mocha failure has its own [historical source record](../../data/supplemental/failure_search/README.md).

## Run a case

From the project root, use Python 3.13, Git and a local Docker daemon. Reuse one temporary cache across cases. The pinned image provides Node 20.11.1, npm 10.2.4 and Git. This supplies a comparable environment for the two arms. The historical project may have used additional tooling.

```sh
replay_tmp=$(mktemp -d)
docker pull --platform linux/amd64 node@sha256:e06aae17c40c7a6b5296ca6f942a02e6737ae61bbbf3e2158624bb0f887991b5
python3 -B experiments/replay_cases/replay_lock_change.py highlight-221b049 "$replay_tmp"
python3 -B experiments/replay_cases/replay_lock_change.py summarize
python3 -B scripts/calculate_yield.py
```

Preparation retrieves public commit archives and registry tarballs on the host, verifies the manifest and lockfile against the commit-pinned raw source, and checks tarball integrity against the lockfile. When old and new locks use different algorithms for one URL, both digests are verified. jQuery builds require a real Git tree, so the runner supplies a shallow pack of the selected revision. Mocha revisions that declare canvas 2.11.2 can use its SHA-256-pinned public native release as a local install input.

Four checkout candidates prompted npm to look up peer-dependency version ranges during installation. The [cache helper](peer_cache.py) uses a trusted local Node and npm installation to prepare registry metadata for the isolated runtime. It retains versions published by April 23, 2024 at 17:04:36 UTC, the earliest of those four candidate revisions. The archived responses and their hashes support inspection of that date filter. [Registry receipts](../../data/raw/npm/replay_peer_metadata/)

For those four candidates, a second execution isolates the resolver. Its baseline and candidate use the same image, metadata, options and command. A specific peer conflict after a passing baseline establishes a resolver failure. Passing this check leaves builds and tests to the full replay. The combined ledger counts each case once and links both evidence streams. [Paired checks](../../data/audit/peer_preflight/paired.csv) · [Reproduction instructions](peer_metadata.md)

Only the disposable container executes upstream code. It runs as a non-root user with no network, host mounts or credentials, a read-only root, bounded temporary storage, and CPU, memory, process and time limits. Both arms run the published install, build where applicable, and project test command. The Jest and Mocha adapters capture assertion identities. For other frameworks the logs preserve the commands and results. Passing a subset of tests supports a partial result. The jQuery adapter also runs the published Promises/A+ contract suite.

Every run gets a new directory under [results](../results/lockfile-replays/). It contains the exact commands, outputs, and outcome. The latest completed run per case feeds the summary. The [failure-review ledger](../../data/audit/replay_failure_reviews.csv) links case-specific attributions, where the evidence supports them. An unsuccessful install caused by unavailable artifacts, an abort shared with the baseline, or a missing environment prerequisite leaves the integration outcome unknown. A successfully reproduced candidate failure can therefore count toward reproducibility and the negative class at the same time.
