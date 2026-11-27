# Reproduce the audit and coordinate review

Open `PHASE-1-REPORT.md` for the study decision and `WORK-LIST.md` for the preparation checklist. The Phase 1 handoff contains the original 700-row CSV, compact source snapshots, derived tables, blinded packets and original and new analysis scripts. It preserves the project's relative paths. No publisher PDFs or third-party experiment exports are redistributed.

## Materials requested

| Material | Location |
| --- | --- |
| Original data | [Frozen 700-row CSV](inputs/original/cases.csv) and [public release](https://github.com/17324Mahir/When-Do-Security-Updates-Work/releases/tag/network-cohort-v1). The original CSV's SHA-256 is recorded in the [verification receipt](audit/validation-receipt.json). |
| Analysis scripts | `Analysis-scripts.zip` beside this document contains the original 700-case collectors, helper modules, rules, workflow and all Phase 1 analysis. The full handoff contains the same scripts together with their evidence. |
| 14 packages | [Selection, purposes, primary registry sources and case counts](audit/package-panel.csv). |
| Original search queries | [168 exact queries in plain text](audit/search-queries.txt), [complete search receipts and retained identifiers](audit/package-week-frame.csv), [ranking and screening decisions](audit/screening.csv), and the original compressed frame in `inputs/original`. |
| Supplemental CI checks | [All 88 revision-side lookups](audit/ci-reconciliation-88-sides.csv), [49 newly paired proposals](audit/ci-reconciliation-49-proposals.csv) and [all 700 before/after classifications](audit/ci-transitions-700.csv). |

## Run the evidence analysis

Use Python 3.9 or later with the standard library. Execute the following from the handoff's top level, the directory containing `paper`, `data` and `scripts`. The core measurements and packet builds use the included evidence snapshots. Running these local commands does not contact the sampled projects.

```sh
P=paper/qpain2027/phase1
python3 "$P/analysis/reconcile.py"
python3 "$P/analysis/design_review.py"
python3 "$P/analysis/upstream_sources.py"
python3 "$P/analysis/graph_characteristics.py"
python3 "$P/analysis/advisory_differences.py"
python3 "$P/analysis/source_metadata.py"
python3 "$P/analysis/ci_metadata_all.py"
python3 "$P/analysis/cohort_results.py"
python3 "$P/analysis/review_packets.py"
python3 "$P/analysis/validate_release.py"
```

To reconstruct the graphs and per-installation/advisory tables from their frozen source projections, fetch the 15 compact graph bundles from the public release to temporary storage. The commands below use the GitHub CLI for read access. Re-running discovery against today's mutable search results is unnecessary. The original workflow is included as source documentation.

```sh
CACHE=$(mktemp -d)
python3 "$P/analysis/prepare_inputs.py" --graph-cache "$CACHE/graphs"
python3 "$P/analysis/cohort_audit.py" "$CACHE/graphs"
python3 "$P/analysis/graph_characteristics.py"
python3 "$P/analysis/advisory_differences.py"
python3 "$P/analysis/cohort_results.py"
python3 "$P/analysis/validate_release.py" --graph-cache "$CACHE/graphs"
```

Seven fields inside each reviewer packet cover revision association, checkout, component, installation, build, tests and dependency exercise. `inputs/deep200` and `inputs/job-locators` hold the time-specific sources used. For a new capture date, work in a fresh copy. Run `deep_ci.py` with an empty `inputs/deep200` in that copy, then `evidence_locators.py` with an empty `inputs/job-locators`. The scripts resume any existing snapshot. Report missing sources and retrieval time, since logs can expire. The capture preserves fingerprints and structured clues and discards console text.

The supplementary metadata export gives every proposal the same bounded lookup for check identifiers. It reuses the selected 200 inventories and adds check metadata for the other 500. The frozen 426/475 reconciliation and the 200-case log inclusion probabilities use their original evidence. To collect a later identifier snapshot in a separate copy, run `ci_metadata_all.py --capture --cache "$CACHE/ci-ids"` after the 200 inventories are available.

The dated GHAD and OSV evidence is sufficient to replay the four comparisons offline after the graph fetch. To independently reconstruct those source snapshots, run the following only in a separate research copy. The bounded fetch starts before the earliest opening to recover the relevant first-parent history. The GHAD script uses read-only GitHub API access for missing blobs. The published index is retained at its original relative path. A later OSV response is a new observation.

```sh
git clone --no-checkout --single-branch --branch main --filter=blob:none \
  --shallow-since=2026-08-25T00:00:00Z https://github.com/github/advisory-database.git "$CACHE/ghad"
python3 "$P/analysis/history_sources.py" "$CACHE/ghad" \
  "$P/inputs/original/checkpoint-001383.json.gz" "$P/inputs" \
  data/followup/eligibility/advisories.json.gz
python3 "$P/analysis/osv_sources.py"
```

The optional `upstream_sources.py --capture --cache "$CACHE/source-receipts"` command fetches the four upstream files per PR, compares their original and freshly derived graph digests, and caches only small receipts. The study checked 597,156,595 uncompressed bytes this way. The command `source_metadata.py --capture` captures a new npm and bibliographic metadata edition. The command `compare_studies.py "$CACHE"` retrieves the two external deposits into the temporary directory and verifies their advertised digests and reproducible counts.

## Independent rating and adjudication

1. Send just [Reviewer A's packet](review/Reviewer-A.zip) to the primary reviewer and just [Reviewer B's packet](review/Reviewer-B.zip) to the second reviewer. The full handoff, report and selection crosswalk disclose the strata. Each reviewer independently completes two revision rows and one pair row per assigned case. Each decision needs evidence. A is assigned 200, B is assigned 50 of those 200.
2. Retain the two original returned packets in separate folders with their capture date and checksums. Do not overwrite these initial responses. Open the two returned forms for analysis only after both reviewers finish.
3. Run `python3 "$P/analysis/agreement.py" returned-A returned-B adjudication`. The program checks IDs, categories, sources and paired denominators. It outputs per-dimension cross-tabs, raw agreement, unweighted Cohen's kappa and missing counts, separately by side. Kappa is undefined when expected agreement is one. The program declines to report agreement from blank packets.
4. Review disagreements against the cited sources. A consensus meeting or third reviewer records the final decision, evidence, reason and adjudicator in a copy of `adjudication.csv`. Insufficient evidence remains a permissible final rating. Preserve both original judgments.
5. Run `python3 "$P/analysis/review_analysis.py" returned-A returned-B adjudication/final.csv review-results` on finalized pair decisions. It reports stratum-weighted proportions for the 700, paired workflow/target evidence, H4 and a conditional proportion among established/contradicted case pairs. Complete any remaining dimension-level disagreements and report missingness alongside the consensus results. Using a sample's raw 51/200 for the full cohort overlooks the disproportionate design.

## Reproducibility boundary

The analysis protocol's SHA-256 is `db917f3d6c53fbd985eaa515cfe4a46de60054441d391174137c2cd3f8af1461`. It was frozen before these new comparisons, after the original overall clearance and CI counts were known. The manifests in the ZIPs identify individual files. Public release digests independently anchor the source data. Third-party source access may change. Preserve the dated snapshot and record the time of any later comparison. [Data dictionary](DATA-DICTIONARY.md) · [Original source revisions and collection runs](inputs/original/source-provenance.json)
