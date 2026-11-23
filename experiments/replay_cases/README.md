# Replaying the two actions/checkout updates

| Pull request | Package | Locked change | First patched version |
| --- | --- | --- | --- |
| [1406](https://github.com/actions/checkout/pull/1406) | tough-cookie | 4.0.0 → 4.1.3 | [4.1.3](https://github.com/advisories/GHSA-72xf-g2v4-qvf3) |
| [1643](https://github.com/actions/checkout/pull/1643) | word-wrap | 1.2.3 → 1.2.5 | [1.2.4](https://github.com/advisories/GHSA-j8xg-fqg3-53r7) |

For each PR the input pair consists of the PR commit and its immediate parent. The case record contains both full SHAs. These development dependency updates come from the same project, so the two observations provide limited evidence about other projects and production installations.

## Reproduction

Run from the thesis folder after collecting the PR evidence. Use a fresh temporary directory for source archives and the shared dependency cache. The image specifies Linux amd64, Debian Bookworm, Node 20.11.1 and npm 10.2.4. The pinned environment makes the two arms comparable. GitHub's original hosted runner environment for each PR remains unknown.

```sh
replay_work=$(mktemp -d)
docker pull --platform linux/amd64 node@sha256:e06aae17c40c7a6b5296ca6f942a02e6737ae61bbbf3e2158624bb0f887991b5
for pr in 1406 1643; do
    python3 experiments/replay_cases/replay_checkout.py "$pr" prepare "$replay_work"
    python3 experiments/replay_cases/replay_checkout.py "$pr" execute "$replay_work"
done
```

Preparation downloads the two commit archives, compares their manifest and lockfile bytes with the historical evidence, then verifies the tarball bytes with the hashes in those lockfiles. The program passes source and cache into disposable containers through standard input. Each revision runs with networking disabled, a non-root user, a read-only root filesystem, temporary storage, two CPU cores, a 4 GiB memory limit and a 256-process limit.

The per-arm command file and log record the clean offline installation, project build, Jest suite, and the installed versions found by `npm ls`. The script checks the installed package version in both arms against the fixed, advisory-reviewed version pair in the table. Test identity is the pair of relative suite path and Jest assertion full name. A positive result requires both clean installs, both builds, both test suites, preservation of all previously passing named assertions, and the verified change in installed package version.

The case-level CSV counts each PR once. Each timestamped run directory preserves separate logs, commands, assertion lists and outcomes. The initial slim-image run for PR 1643 lacked Git. Nine assertions failed in the same suite on both revisions, so that environment produced UNKNOWN. The full image supplies Git 2.39.2. The outcomes describe these controlled local build-and-test runs. GitHub Actions service integrations and its original runner image are outside this experiment.
