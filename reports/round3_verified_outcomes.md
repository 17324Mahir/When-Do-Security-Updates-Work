# Verified outcomes from recent npm security PRs

**November 23, 2026.** The pilot now has **22 verified upstream outcomes from 20 PRs across 16 repositories**. Fourteen changes succeeded and eight failed. This round added 12 outcomes to the prior ten. Two test-failure reviews were already underway when the count reached 20. Both met the same criteria and are included. [Cumulative ledger](../data/round3/verified_outcomes.csv) · [Counts by scope](../data/round3/counts.csv)

## What I checked

- Linked 13 advisory IDs that had not appeared in the ten previously verified outcomes. The cumulative ledger now covers 22 distinct advisories across nine package names. Several are addressed together in the same change. [Advisory IDs by revision](../data/round3/verified_outcomes.csv)
- Carried forward the ten verified upstream revision pairs from the November 22 checkpoint. The original 30-repository cohort and its historical 2024 replays remain separately identifiable. [Previous reviews](../data/recent_round/reviewed_paths.csv) · [Historical replay ledger](../data/processed/replay_ledger.csv)
- Traced the changed npm lockfiles to the affected transitive packages and advisories. For the five additional passing PRs, the exact first parent and landed commit passed installation, build and comparable tests. Four Dependabot updater logs identified a security update, and the ApiDOM author linked the triggering security alert. [Five paired comparisons](../data/round3/successes/README.md)
- Examined unmerged changes, failed intermediate commits, superseding PRs and merged fixes. For GitHub pull-request jobs, the checked-out merge and the nominated candidate were compared through their Git trees. The cumulative CSV records the candidate and tested commit separately. [SharpTicker revisions](../data/round3/builds/verified_builds.csv) · [Mnemo and IBM revisions](../data/round3/paired/reviewed_paths.csv) · [Additional regression reviews](../data/round3/regressions/reviewed_paths.csv)
- Counted each repository and candidate revision once. A second failing matrix job, an additional advisory on the same upgrade or a later merge of the same tree contributed no extra label. A failed proposal and a materially different working repair can both count against the original working baseline. [Counting script](../scripts/report_round3.py)

## What broke

| Repository | Evidence from the working parent, candidate and repair |
| --- | --- |
| **SharpTicker #242 and #243** | The security update changed the dashboard dependencies. Vue type-checking then failed in two unchanged components with TS2339 and TS7006. The superseding update kept the advisory fixes, built, and passed all 328 dashboard tests seen on the parent. [Parent](https://github.com/msx752/SharpTicker/actions/runs/44916838752/job/136884238550) · [Failed build](https://github.com/msx752/SharpTicker/actions/runs/44917368637/job/136885750744) · [Passing repair](https://github.com/msx752/SharpTicker/actions/runs/44922383548/job/136901014280) |
| **Mnemo #117** | A grouped update installed undici 8.12.3. Four Vitest workers crashed inside undici on Node 22.12.0. The repair restored undici 8.10.1 and retained six brace-expansion advisory fixes. The same 64 unit and 22 integration tests passed on the parent and repair, alongside the build. [Parent](https://github.com/fwgadmin/mnemo/actions/runs/43457657127/job/131995943590) · [Failed tests](https://github.com/fwgadmin/mnemo/actions/runs/43460352410/job/132005290637) · [Passing repair](https://github.com/fwgadmin/mnemo/actions/runs/43461139841/job/132008054640) |
| **Gliederungskarte #31** | All 46 tests passed on the parent. The candidate removed vulnerable transitive serialize-javascript by upgrading webpack from 4.42.0 to 5.113.0. An unchanged production-bundle test failed because html-webpack-plugin tried to load a removed webpack module. The other 45 tests passed. This counts once at the test stage. [Parent](https://github.com/tjarksaul/gliederungskarte/actions/runs/44752501501/job/136343689918) · [Failed bundle test](https://github.com/tjarksaul/gliederungskarte/actions/runs/44752679213/job/136344293342) |
| **RTLCSS #358** | Dependabot updated Mocha to fix transitive serialize-javascript. The parent ran its suite on Node 14.21.3. On that same CI lane, Mocha 12 failed at startup while parsing an unsupported import attribute, before the application assertions ran. [Parent](https://github.com/MohammadYounes/rtlcss/actions/runs/43288898629/job/131429562079) · [Failed test runner](https://github.com/MohammadYounes/rtlcss/actions/runs/43289221205/job/131461185220) |
| **IBM Data Product Exchange Node SDK #38** | The parent built and passed 234 tests. The first candidate failed at `npm ci` because required lockfile entries were missing. The final revision built and passed 234 tests, but npm still bundled advisory-affected minimatch 10.2.5. The failed install counts. The merged revision stays outside the success count. [Parent](https://github.com/IBM/data-product-exchange-node-sdk/actions/runs/41396365223/job/125118447842) · [Failed install](https://github.com/IBM/data-product-exchange-node-sdk/actions/runs/41446238573/job/125279903734) · [Passing CI with residual vulnerability](https://github.com/IBM/data-product-exchange-node-sdk/actions/runs/41449085793/job/125289509062) |

For grouped PRs, the outcome belongs to the submitted change. The recorded advisory identifies the security target. The diagnostic identifies the dependency or command that failed. These can be different, as Mnemo illustrates. For a success, the scope is the named advisory, the inspected lockfile and the project gates that ran. The public PR may document other outstanding advisories. [Mnemo PR and remaining advisories](https://github.com/fwgadmin/mnemo/pull/117)

## What the milestone establishes

| Verified upstream revision pairs | Prior checkpoint | Added this round | Total |
| --- | ---: | ---: | ---: |
| Successful remediation | 7 | 7 | **14** |
| Install failure | 3 | 1 | **4** |
| Build failure | 0 | 1 | **1** |
| Test failure, including test-runner startup | 0 | 3 | **3** |
| **All outcomes** | **10** | **12** | **22** |

Seven outcomes came from the original repository cohort and 15 came from additional repositories. All eight verified failures came from those additional projects. Eighteen outcomes concerned the frozen 17-package panel. Four concerned browserslist or serialize-javascript outside that panel. The search deliberately followed red jobs and documented repairs, and several observations share a repository or a starting commit. These data demonstrate that both outcomes can be verified from public evidence. Estimating a failure rate or training and evaluating a predictive model requires a larger sample selected independently of CI outcome, with related revision pairs kept together. The historical cohort still has **39 qualifying advisory instances** against the separate target of 50. [Scope counts](../data/round3/counts.csv) · [Historical advisory findings](../data/recent_round/panel/cohort_findings.csv)

The GitHub links identify the public jobs. The local case archives retain the evidence for offline verification as hosted logs expire. [Rebuild instructions](../README.md)
