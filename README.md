# When Do Security Updates Work?

## Current paper dataset

The conference-paper study measures whether security updates clear affected versions of indirect npm networking dependencies and what continuous integration evidence survives for the updated component. The case index, dependency evidence and CI records are stored as downloadable GitHub release files. The study targets one proposal per distinct owner and repository across 700 projects. [Dataset and current counts](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/tag/network-cohort-v1) · [Collection and data guide](paper/qpain2027/README.md)

## Earlier research pilot

This thesis studies security fixes for transitive npm dependencies: packages a project installs through another dependency. It compares the lockfiles before and after each proposed fix and checks whether the affected package still installs, builds and passes its tests.

In a retrospective sample of 30 security pull requests, 26 cleared the targeted advisories. The original assessment found 16 successes. A subsequent primary re-audit found 15 verified successes, zero verified failures and 15 inconclusive proposals. A separate targeted search documented eight failures during installation, build or testing. The thesis focuses on remediation outcomes and leaves prediction for future work. [Pilot findings](reports/followup_experiment.md)

A prospective study now tracks new pull requests across 75 repositories and saves lockfiles and CI logs while they are available. [Study protocol](data/prospective/README.md) · [Work completed](reports/pilot_summary.md) · [Thesis progress report](reports/When%20Do%20Security%20Updates%20Work%20-%20An%20Empirical%20Study%20of%20Vulnerable%20Transitive%20Dependencies%20in%20npm%20Projects.docx) · [Reproduction guide](REPRODUCING.md)
