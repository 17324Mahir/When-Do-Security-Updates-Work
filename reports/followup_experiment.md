# Follow-up experiment on transitive npm security updates

**Decision, November 23, 2026.** Keep prediction as future work. The empirical thesis on whether transitive npm fixes clear their advisories and preserve the project’s install, build and tests is supported. The frozen follow-up yielded **16 verified successes, zero verified failures and 14 inconclusive attempts**. Neither prediction checkpoint was reached. [All 30 results](../data/followup/outcomes.csv) · [Counts](../data/followup/counts.json)

## How the first 30 were selected

The repository list, eligibility criteria, UTC window, ordering, label definitions and decision thresholds were frozen before PR enumeration. This was a retrospective sample selected without looking at CI. The frame used up to 15 of the most-starred public, enabled, unarchived, non-fork JavaScript or TypeScript repositories in each of six specified GitHub organizations. Five organizations contributed 15 repositories apiece. All 60 repositories returned for webpack-contrib were archived, so it contributed zero. This frame describes popular projects in specific organizations. [Frozen list](../data/followup/protocol.json) · [Organization inventory rule](../data/followup/frame/rule.json) · [Eligibility and outcome rules](../data/followup/frame/eligibility.txt)

Across those 75 repositories, 968 PRs opened from October 1 through November 21, 2026 UTC. GitHub's PR connections were paginated for every repository without filtering by author or merge status. The opening time, repository name and PR number determined the order. The first 194 PRs yielded 30 eligible proposals from 15 repositories. Every earlier opening has an eligibility decision. The thirtieth eligible PR opened on October 11 at 16:58:48 UTC. The 774 later openings were unneeded for this sample and have no part in its eligibility or outcome denominators. [All openings](../data/followup/discovery/prs.csv) · [First 194 decisions](../data/followup/screened_prefix.csv) · [Frozen sample receipt](../data/followup/sample_receipt.json)

The repository protocol was frozen at 18:40:32 UTC on November 22. The ordered sample was locked at 18:48:04 UTC that day, before inspecting project CI. Both timestamps fall on November 23 in Dhaka. Selection required documented security intent and an affected indirect dependency in the pre-update npm lockfile. PR descriptions sometimes mention test results. Eligibility decisions used the stated purpose and dependency evidence, and the upstream CI query began after the sample lock. Dependabot creation logs helped distinguish security updates from scheduled version bumps. When a PR opened with a stack of commits, its submitted head and the parent before the stack defined the comparison. The ledger records later force-pushes through the underlying case evidence. [Eligibility method and sources](../data/followup/eligibility/README.md) · [npm opening stacks](../data/followup/lineage/npm-stacks.json)

## What happened on upstream CI

| Organization | First eligible PRs in the sample | Verified successes | Verified failures | Inconclusive |
| --- | ---: | ---: | ---: | ---: |
| aws-actions | 14 | 9 | 0 | 5 |
| octokit | 10 | 4 | 0 | 6 |
| npm | 5 | 2 | 0 | 3 |
| fastify | 1 | 1 | 0 | 0 |
| **Total** | **30** | **16** | **0** | **14** |

The 16 verified upgrades span nine repositories. Fourteen attempts remained in the denominator. The principal evidence gaps account for all 14.

| Why the initial revision stayed inconclusive | PRs |
| --- | ---: |
| CI tested the repository root while the update changed a separate documentation package | 4 |
| A red candidate workflow exposed no CI jobs or attributable diagnostic | 3 |
| The project provided no applicable upstream CI on either revision | 2 |
| The exact parent had only a skipped job after generated files were committed | 2 |
| Parent consoles expired and the surviving records could not establish the baseline tests | 2 |
| Tests passed but the separately defined package build was unobserved | 1 |

One positive comparison is npm/cli #10088. It cleared the five targeted production dependencies, built the documentation, packaged the CLI, and passed the same 124 CLI test files and seven smoke-test files as its parent. Its release-branch backport was independently checked under the sample's one-row-per-PR rule. [Production target evidence](../data/followup/eligibility/npm-review/10088-targets.json) · [Parent test job](https://github.com/npm/cli/actions/runs/36925902333/job/110583022676) · [Candidate test job](https://github.com/npm/cli/actions/runs/37524506435/job/112477970766)

The distinction between an observed error and a verified upgrade-induced failure matters for aws-actions/setup-sam #148. Jest failed to load a dependency in the candidate. Two earlier green checks survived, but their logs had expired and neither check retained test steps or a usable test summary. The evidence establishes a candidate error. It leaves unresolved whether the previously working parent ran the same effective test gate. [Parent check](https://github.com/aws-actions/setup-sam/actions/runs/25237272685/job/74006025986) · [Candidate error](https://github.com/aws-actions/setup-sam/actions/runs/38027812413/job/114142286494) · [Archived control search](../data/followup/ci/cases/aws-actions/setup-sam/148/baseline-alternate-sources.json)

During selection, 26 initial lockfile changes had verified clearance for the recorded target scope, three retained an affected copy, and one grouped clearance was unresolved. The integration outcome additionally required the project to exercise the changed component. For four Octokit PRs, the updated packages were in the standalone Gatsby documentation project, while the observed candidate jobs built or tested the root package. [Eligibility fields and integration outcomes](../data/followup/outcomes.csv)

## Implications for the thesis

The prespecified rule required **at least 20 verifiable outcomes out of 30** and **verified failures in at least three unrelated projects** before expanding data collection for prediction. The experiment reached **16 of 30 (53.3%)** and **zero projects with verified failures**. Fourteen unknowns prevent an estimate of the underlying failure frequency. The earlier targeted cases remain valuable for explaining what breaks. They were identified under a different sampling rule and cannot supply the negative labels for a prediction evaluation in this sample.

Choose the empirical topic. Report advisory clearance, verification yield, evidence gaps and documented failure modes. A useful thesis result is identifying when a green workflow gives enough evidence about the changed dependency. If prediction is revisited, a prospective collection that captures the original parent and candidate logs while both are available would address one observed obstacle. Model evaluation would still require failures across held-out projects.

The new sample is independent of the earlier search for red jobs and repairs. None of its 30 PRs appears in the earlier 22-outcome verified ledger. Within the new sample, npm/cli, octokit/rest.js and aws-actions/configure-aws-credentials each contributed five PRs. Both npm backports and closely related dependency updates can share substantial code and tests. The sample provides a feasibility result for this frame and observation window. [Frozen PRs](../data/followup/sample.csv) · [Earlier verified outcomes](../data/round3/verified_outcomes.csv)

An independent AI-assisted review assessed ranks 5, 10, 15, 20, 25 and 30 without the primary labels. All six outcome labels agreed, including the inconclusive case. This checks consistency on the prespecified subset. The evidence can be audited locally. [Independent review](../data/followup/independent_review.csv) · [Agreement](../data/followup/review_agreement.csv) · [Offline rebuild](../data/followup/README.md)
