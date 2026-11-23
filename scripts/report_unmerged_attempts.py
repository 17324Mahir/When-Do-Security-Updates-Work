"""Emit reviewed unmerged change–advisory rows from offline lock, ancestry and PR evidence."""
from collections import defaultdict
import json
from collect_repositories import write_csv
from match_advisories import matching_fixes
from review_pilot_prs import AUDIT, PROC, csv_rows

REVIEWS={
 ("mochajs/mocha","5071"): ("primary_security_attempt","Security issue and PR describe a broad npm audit fix. Issue explicitly names tough-cookie. Semver clearance is observed in the locked versions. The PR closed following a decision to overhaul the website."),
 ("actions/checkout","1698"): ("secondary_routine_update","The grouped dependency update left affected semver 6.3.0. PR 1703 names it among a group with CI build failures; there is no individual archived failing step. The closing bot comment says the updates ceased to be available."),
 ("actions/checkout","1409"): ("supplemental_before_window","Candidate dates to July 2023. The PR closed in 2024. The baseline predates the cohort snapshot."),
 ("actions/checkout","1413"): ("supplemental_before_window","Candidate dates to July 2023. The March 2024 PR comment identifies its successor as #1643."),
}


for number in ("1699","1700","1702"):
    REVIEWS["actions/checkout",number]=(
        "secondary_routine_update",
        "PR 1703 cites the component among a group with CI build failures. The individual checks page lists no jobs. "
        "Semver 6.3.0 remained affected. Closing comments say the named dependencies became up to date."
    )


def main():
    instance={r["instance_id"]:r for r in csv_rows(PROC/"vulnerabilities.csv")}
    catalog={r["ghsa_id"]:r for r in csv_rows(PROC/"advisories.csv")}
    linked={(r["repo_id"],r["pr_number"]) for r in csv_rows(AUDIT/"candidate_pr_lineage.csv") if r["ancestry"]=="verified"}
    rows=[]
    for case in csv_rows(AUDIT/"historical_pr_screen.csv"):
        key=case["repo_id"],case["pr_number"]
        if key not in REVIEWS:continue
        scope,note=REVIEWS[key]
        if case["pr_state"]!="CLOSED":raise ValueError("Unexpected candidate state")
        if scope.startswith(("primary_","secondary_")) and key not in linked:raise ValueError("Unverified ancestry")
        by_advisory=defaultdict(list)
        for instance_id in case["matched_instance_ids"].split("|"):
            by_advisory[instance[instance_id]["ghsa_id"]].append(instance_id)
        changes={r["advisory"]:r for r in json.loads(case["target_version_changes"])}
        for advisory,ids in by_advisory.items():
            ch=changes[advisory]
            affected=lambda v: matching_fixes(v,json.loads(catalog[advisory]["archive_ranges"]))
            persisting=sorted(v for v in ch["after"] if affected(v))
            rows.append({"attempt_id":f"{key[0]}#{key[1]}@{case['head_sha']}", "repo_id":key[0],
                         "pr_number":key[1], "pr_url":case["pr_url"],"scope":scope,"base_sha":case["base_sha"],
                         "head_sha":case["head_sha"],"candidate_date":case["candidate_committed_at"],
                         "ghsa_id":advisory,"package_name":ch["package"],"discovery_instance_ids":"|".join(sorted(ids)),
                         "before_versions":"|".join(ch["before"]),"after_versions":"|".join(ch["after"]),
                         "affected_versions_remaining":"|".join(persisting),"vulnerability_removed":int(not persisting),
                         "resolver_success":"UNKNOWN","build_success":"UNKNOWN","test_success":"UNKNOWN",
                         "historical_integration_label":"UNKNOWN","evidence_dir":case["evidence_dir"],"notes":note})
    fields=("attempt_id repo_id pr_number pr_url scope base_sha head_sha candidate_date ghsa_id package_name "
            "discovery_instance_ids before_versions after_versions affected_versions_remaining vulnerability_removed "
            "resolver_success build_success test_success historical_integration_label evidence_dir notes").split()
    write_csv(PROC/"unmerged_advisory_attempts.csv",fields,rows)
    print(f"{len(rows)} PR/advisory pairs across {len({r['attempt_id'] for r in rows})} unmerged PRs")


if __name__=="__main__":main()
