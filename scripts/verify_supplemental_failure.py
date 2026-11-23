"""Validate the outcome for one out-of-window bulk remediation using the archived evidence."""
import hashlib
import json
import re

from collect_repositories import ROOT, write_csv
from collect_advisories import npm_intervals
from match_advisories import matching_fixes
from reconstruct_graph import reconstruct


STUDY = ROOT / "data/supplemental/failure_search"
CASE = STUDY / "reviews/mochajs/mocha/5683"
BASE = "bbd0ace3a489fd562e9881c50532d6e18db7eadc"
HEAD = "edb942d508633489ade1d71d774b68b2d3e61c04"
REPAIR = "ea21f1a25e28e558327898498d06c770deb49cf0"
REPO = "mochajs/mocha"


def payload(path):
    data = path.read_bytes()
    receipt = json.loads((path.parent / "receipt.json").read_bytes())
    if receipt["http_status"] != 200 or hashlib.sha256(data).hexdigest() != receipt["sha256"]:
        raise ValueError(f"Invalid evidence capture {path}")
    return data


def locked(revision):
    manifest = json.loads(payload(CASE / revision / "package/package.json"))
    lock = json.loads(payload(CASE / revision / "lock/package-lock.json"))
    rows, _, summary = reconstruct(manifest, lock, {"repo_id": REPO, "snapshot_id": REPO + "@" + revision,
                                                    "commit_sha": revision})
    copies = [r for r in rows if r["package_name"] == "form-data"]
    if summary["status"] != "resolved" or not copies or any(
        r["is_direct"] != "false" or r["registry_eligible"] != "true" for r in copies
    ):
        raise ValueError("Unverified graph or unexpected package identity")
    versions = {r["installed_version"] for r in copies}
    if len(versions) != 1:
        raise ValueError("Expected exactly one installed version")
    return versions.pop(), min((r["dependency_path"] for r in copies), key=len)


def check_job(path, sha, job_id, expected):
    records = json.loads(payload(path))["check_runs"]
    matches = [r for r in records if r["id"] == job_id and r["head_sha"] == sha]
    if len(matches) != 1 or matches[0]["conclusion"] != expected or matches[0]["name"] != "tsc / tsc":
        raise ValueError("Check run differs from the reviewed job")
    return matches[0]["details_url"]


def main():
    history = {row["sha"]: [p["sha"] for p in row["parents"]]
               for row in json.loads(payload(CASE / "commits/commits.json"))}
    parent, = history[HEAD]
    if BASE not in history[parent] or history[REPAIR] != [HEAD]:
        raise ValueError("Candidate does not descend from the reviewed baseline and precede its repair")
    diff = payload(CASE / "candidate-diff/response.txt")
    if re.findall(rb"^diff --git (.+)$", diff, re.M) != [b"a/package-lock.json b/package-lock.json"]:
        raise ValueError("Additional files changed between the CI comparison revisions")
    old, path = locked(BASE)
    new, _ = locked(HEAD)
    advisory = json.loads(payload(CASE / "advisory/form-data.json"))
    ranges = npm_intervals(advisory, "form-data")
    if not matching_fixes(old, ranges) or matching_fixes(new, ranges):
        raise ValueError("Archived package versions do not establish the advisory fix")
    baseline = payload(CASE / "baseline-run/page.html").decode()
    group = re.search(r'data-job-id="tsc\.script".*?</button>', baseline, re.S)
    if (BASE not in baseline or not group or 'completed successfully:' not in group[0]
            or not re.search(r'1\s+job completed', group[0])):
        raise ValueError("The baseline TypeScript job was not verified")
    failed = check_job(CASE / HEAD / "check-runs/checks.json", HEAD, 62767715021, "failure")
    repaired = check_job(CASE / "checks/checks.json", REPAIR, 63611864152, "success")
    annotations = payload(CASE / "compile-job/response.txt").decode()
    if not all(s in annotations for s in ("Process completed with exit code 2", "IMinimatch", "IOptions",
                                          "minimatch/dist/commonjs/index")):
        raise ValueError("Missing candidate compilation diagnostics")
    row = dict(attempt_id="supp-mocha-5683-bulk-audit-edb942d", repo_id=REPO,
               pr_url="https://github.com/mochajs/mocha/pull/5683", base_sha=BASE,
               head_sha=HEAD, repair_sha=REPAIR, target_package="form-data", advisory_id=advisory["id"],
               old_version=old, target_version=new, baseline_dependency_path=path,
               vulnerability_removed="1", baseline_typescript_build="1", build_success="0",
               test_success="UNKNOWN", success_label="0", label_scope="bulk remediation path",
               baseline_ci="https://github.com/mochajs/mocha/actions/runs/21754392594", candidate_ci=failed,
               repair_ci=repaired, evidence_directory=str(CASE.relative_to(ROOT)))
    write_csv(STUDY / "verified_outcomes.csv", list(row), [row])
    print("Verified the supplemental bulk lockfile remediation failure against the baseline and repaired revision.")


if __name__ == "__main__":
    main()
