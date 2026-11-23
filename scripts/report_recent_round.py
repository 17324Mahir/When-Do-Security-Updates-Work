"""Combine the case-level reviews without pooling different repositories, revisions or CI scopes."""
import csv
import gzip
import json
from collections import Counter

from collect_repositories import ROOT, write_csv
from recent_panel import load_panel

ROUND = ROOT / "data/recent_round"


def read(path):
    with path.open(newline="") as source:
        return list(csv.DictReader(source))


def row(pr_url, base, candidate, package, advisory, label, reason, evidence,
        baseline_ci, candidate_ci, *, ci_repo=None, ci_head=None):
    repo, pr = pr_url.removeprefix("https://github.com/").split("/pull/")
    return dict(repo=repo, pr=pr, pr_url=pr_url, base_sha=base, candidate_sha=candidate,
                ci_revision=ci_head or candidate, package=package, advisories=advisory,
                outcome=label, ci_repo=ci_repo or repo, evidence_scope=reason,
                baseline_ci=baseline_ci, candidate_ci=candidate_ci, review=evidence)


def collect():
    cases = []
    relative = "successes/reviews.csv"
    labels = {"verified_success": "SUCCESS", "verified_gates_baseline_audit_failed": "SUCCESS",
              "partial_install_test": "UNKNOWN"}
    for r in read(ROUND / relative):
        cases.append(row(r["pr_url"], r["baseline_sha"], r["landed_sha"], r["package"],
                         r["advisory"], labels[r["outcome"]], r["outcome"], relative,
                         r["baseline_job"], r["landed_job"]))

    jq = ROUND / "jquery-5926"
    with gzip.open(jq / "api/pr/response.gz") as f:
        pr = json.load(f)
    jobs = [json.loads((jq / arm / "console-summary.json").read_bytes())["Browser Tests"]
            for arm in ("baseline", "candidate")]
    ci = [f'https://github.com/jquery/jquery/actions/runs/{j["run"]}/job/{j["job"]}' for j in jobs]
    with gzip.open(jq / "api/candidate-commit/response.gz") as f:
        commit = json.load(f)
    cases.append(row(pr["html_url"], commit["parents"][0]["sha"], commit["sha"], "brace-expansion",
                     "|".join(r["advisory"] for r in read(jq / "advisories.csv")), "SUCCESS",
                     "matched_push_jobs", "jquery-5926/advisories.csv", *ci))

    for relative, ci_keys in [("org2html/outcomes.csv", ("baseline_build", "candidate_build")),
                              ("turbodocx-46/outcomes.csv", ("baseline_ci", "candidate_ci"))]:
        for r in read(ROUND / relative):
            label = {"0": "FAILURE", "1": "SUCCESS", "UNKNOWN": "UNKNOWN"}[r["strict_label"]]
            reason = {"FAILURE":"npm_ci_install", "SUCCESS":"matched_build_and_suite",
                      "UNKNOWN":"community_package_policy_only"}[label]
            cases.append(row(f'https://github.com/{r["repo"]}/pull/{r["pr"]}', r["baseline_sha"],
                             r["candidate_sha"], r["package"], r["advisory"], label, reason,
                             relative, *(r[k] for k in ci_keys),
                             ci_head=r.get("tested_sha") or r["tested_candidate_sha"]))

    relative = "failures/review.csv"
    for r in read(ROUND / relative):
        label = {"0": "FAILURE", "UNKNOWN":"UNKNOWN"}[r["paired_failure_label"]]
        cases.append(row(r["pr_url"], r["base_sha"], r["upgrade_sha"], r["package"], r["advisory"],
                         label, r["evidence_scope"], relative, r["baseline_job_url"], r["failed_job_url"],
                         ci_repo=r["source_repository"], ci_head=r["failed_sha"]))
        if r["separate_repair_success_label"] == "1":
            cases.append(row(r["pr_url"], r["base_sha"], r["repair_sha"], r["package"], r["advisory"],
                             "SUCCESS", "sibling_lockfile_repair", relative, r["baseline_job_url"], r["repaired_job_url"]))
    return cases


def main():
    cases = collect()
    cohort = {r["repo_id"].lower() for r in read(ROOT / "data/audit/cohort.csv")}
    panel = set(json.loads((ROUND / "panel/selection.json").read_bytes())["package_names"])
    active_advisories = load_panel("recent")
    seen = set()
    for r in cases:
        key = r["repo"], r["base_sha"], r["candidate_sha"]
        if key in seen or not (ROUND / r["review"]).is_file():
            raise ValueError(f"Duplicate pair or missing review for {key}")
        seen.add(key)
        r["original_cohort_repo"] = str(r["repo"].lower() in cohort).lower()
        r["in_new_package_panel"] = str(r["package"] in panel).lower()
        if r["package"] in panel and any((r["package"], advisory) not in active_advisories
                                          for advisory in r["advisories"].split("|")):
            raise ValueError(f"Reviewed advisory outside the frozen edition for {key}")
        r["upstream_ci"] = str(r["ci_repo"].lower()==r["repo"].lower()).lower()
        if r["upstream_ci"]=="true" and r["outcome"] in {"SUCCESS","FAILURE"}:
            if not r["baseline_ci"] or not r["candidate_ci"]:
                raise ValueError(f"Missing paired upstream CI for {key}")
    write_csv(ROUND / "reviewed_paths.csv", list(cases[0]), cases)
    upstream = [r for r in cases if r["upstream_ci"]=="true"]
    counts = []
    for name, group in [("all_reviewed_paths",cases), ("upstream_ci",upstream),
                        ("upstream_ci_in_new_panel",[r for r in upstream if r["in_new_package_panel"]=="true"]),
                        ("upstream_ci_outside_panel",[r for r in upstream if r["in_new_package_panel"]=="false"]),
                        ("contributor_fork_ci",[r for r in cases if r["upstream_ci"]=="false"])]:
        tally = Counter(r["outcome"] for r in group)
        counts.append(dict(scope=name, paths=len(group), prs=len({r["pr_url"] for r in group}),
                           repositories=len({r["repo"].lower() for r in group}), successes=tally["SUCCESS"],
                           failures=tally["FAILURE"], unknown=tally["UNKNOWN"]))
    write_csv(ROUND / "counts.csv", list(counts[0]), counts)
    for item in counts:
        print(item)


if __name__ == "__main__":
    main()
