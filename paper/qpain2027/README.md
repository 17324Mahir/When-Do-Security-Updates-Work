# Network dependency security updates in npm projects

This collection records what public npm lockfiles and continuous integration (CI) show after Dependabot proposes a security update to a networking dependency. Each case represents one opening proposal, its immediate parent and one recorded npm component. The release is the dataset. Browsing the case table or reviewing a single case does not require cloning this repository. [Dataset release](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/tag/network-cohort-v1)

## Frozen cohort results

The dataset reached 700 distinct repositories and owners. [Result tables](RESULTS.md) · [Browse the case index](cases.csv) · [CI availability by case](ci-availability.csv)

## Open the data

| Release file | What it contains |
| --- | --- |
| [cases.csv](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/cases.csv) | One row per eligible owner and repository, the two commits, target package, matched advisories, clearance and evidence bundle. |
| [status.json](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/status.json) | Number screened, eligible and unresolved, exclusion reasons and scoped results. |
| protocol-v1.json and frame-v1.json.gz | Frozen package panel, dates, owner exclusions, search records, capped hit counts and rank order. |
| Latest checkpoint and evidence ZIP files | Original PR identity, advisory ranges, per-copy versions, parent dependency chains, content hashes and graph extracts. Only one ZIP is needed for a given case. |
| [ci-status.json](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/ci-status.json), ci-*.json.gz, ci-review-sources.json.gz and ci-review-form.csv | Check inventories, status contexts, log availability and blank response fields for the preselected sample. |
| [validation.json](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/validation.json) | Automated checks of case identities, enrollment order, graph hashes, CI records and review forms, plus counts by package and month. |

For the prespecified human review, download [the independent review kit](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/review-kit-v1.zip). It includes one folder per selected case, the relevant graph extracts and CI records, instructions and a blank response sheet.

For a case, locate its frame rank in the latest checkpoint. Its four source records give the original lockfile and manifest URLs, revision and, when the file could be retrieved, its SHA-256. The case's archive map identifies the before-and-after JSON graph extracts inside its named ZIP. These extracts preserve package names, locations, versions and dependency declarations. Original source bytes are available through revision-specific URLs while upstream retains them. Third-party dependency archives, repository clones and raw CI console text are not part of this release.

## Reading the results

The frame covers 14 network-related packages from 1 September through 21 November 2026 UTC. Each package and seven-day period contributes up to the first 100 matching GitHub search hits ordered by creation. An SHA-256 rank computed from the protocol seed and PR node ID fixes screening order. The first qualifying PR from each distinct GitHub owner and repository is eligible. Forks, marked mirrors, pilot owners and duplicate tree or lockfile transitions are excluded. One project may address multiple known advisories. Shared packages, disclosure dates, scaffolds and maintainers can still produce correlated observations. Search caps and the requirement for recoverable history restrict generalization. [Selection protocol](protocol.json)

Clearance concerns the matched advisory ranges and all identifiable copies in the recorded component's lockfile. Affected parent installations require a dependency path. This retrospective assessment uses a pinned advisory edition and checks publication and withdrawal dates against the proposed commit. Later advisory edits can change what the published range says. Clearance describes a recorded dependency configuration. Runtime use, deployment and direct test execution require additional evidence.

CI inventory uses exact parent and candidate commit objects. Both absence and inaccessible records are recorded. Returned checks can include unrelated workflows, and some relevant CI runs may be attached only to a synthetic merge. The inventory is capped at five suites and 20 jobs per suite per revision, with truncation recorded. For sides with a capped listing and no visible check run or status, a supplementary audit retrieves GitHub’s commit-wide check-run and status totals. The original inventory and the [supplementary availability table](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/download/network-cohort-v1/ci-availability.csv) preserve both observations. Human reviewers can admit a synthetic merge for integration only after proving tree equivalence and effective checkout. Every tenth case enters the deeper paired review, including cases with missing logs. Candidate-only job failures, skipped tests and check badges cannot establish that an update broke a working project. [CI sampling plan](ci-plan.json) · [Instructions for independent review](REVIEW.md)

## Reproduce the collection

The GitHub Actions workflow processes upstream JSON and check records on a hosted runner. It resumes from the latest release checkpoint. Each evidence bundle and numbered checkpoint is retained. The small overview files reflect the latest completed stage. The scripts do not install or execute third-party project code. To inspect or restart a stopped collection, open the workflow in the Actions tab and select **Run workflow** on main. A rerun of the same frozen frame reuses completed evidence. [Collection workflow](../../.github/workflows/qpain-collection.yml)
