"""Verify the selected public CI comparisons and rebuild their CSV offline."""
import argparse
import csv
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from collect_advisories import npm_intervals
from collect_repositories import ROOT
from match_advisories import matching_fixes
from reconstruct_graph import reconstruct
from review_pilot_prs import metadata

STUDY = ROOT / "data/recent_round/successes"


@dataclass(frozen=True)
class Review:
    repo: str
    number: int
    package: str
    old: str
    new: str
    advisory: str
    bot_job: int
    jobs: tuple
    steps: tuple
    commands: tuple
    counts: tuple
    compiled: int
    audit_failed_at_baseline: bool = False


CASES = (
    Review("swagger-api/swagger-ui", 11100, "follow-redirects", "1.16.0", "1.16.1",
           "GHSA-q3jh-wrc6-jgq8", 118791741513, (118052837175, 119178291385),
           ("Install dependencies", "Run all tests", "Build SwaggerUI", "Test build artifacts"),
           ("npm ci", "npm run test:unit", "npm run build", "npm run test:artifact"),
           ("12 skipped, 894 passed, 906 total", "3 passed, 3 total"), 6),
    Review("mozilla/pdf.js", 22432, "follow-redirects", "1.16.1", "1.16.2",
           "GHSA-mrwp-f3q8-3g9p", 126154590410, (126155553875, 126181073650),
           ("Install dependencies", "Run external tests", "Run CLI unit tests with code coverage"),
           ("npm ci", "npx gulp externaltest", "npx gulp unittestcli --coverage --coverage-output build/coverage/unitcli"),
           ("4 specs, 0 failures", "1809 specs, 0 failures, 82 pending specs"), 8),
    Review("actions/dependency-review-action", 1162, "undici", "6.28.0", "6.29.0",
           "GHSA-rfgv-xxqx-mfg5", 109257856570, (110074942057, 110075292882),
           ("Install dependencies", "Test"), ("npm ci --ignore-scripts", "npm test"),
           ("198 passed, 198 total",), 0),
    Review("actions/setup-java", 1274, "undici", "6.28.0", "6.29.0",
           "GHSA-rfgv-xxqx-mfg5", 109267426286, (110701631213, 110707857020),
           ("Install dependencies", "Build", "Test"),
           ("npm ci --ignore-scripts", "npm run build", "npm test"),
           ("1523 passed, 1523 total",), 2, True),
    Review("actions/setup-python", 1379, "undici", "6.29.0", "6.29.1",
           "GHSA-2m5v-pch6-74hx", 121394061537, (135681813513, 135682813256),
           ("Install dependencies", "Build", "Test"),
           ("npm ci --ignore-scripts", "npm run build", "npm test"),
           ("249 passed, 249 total",), 2, True),
)


def ensure(ok, why):
    if not ok:
        raise ValueError(why)


def evidence(path):
    raw = path.read_bytes()
    rec = json.loads((path.parent / "receipt.json").read_bytes())
    ensure(rec["http_status"] == 200 and rec["size_bytes"] == len(raw) and
           hashlib.sha256(raw).hexdigest() == rec["sha256"], f"Invalid receipt for {path}")
    return raw


def data(path):
    return json.loads(evidence(path))


def console(case, job, full_logs):
    path = case / f"console-{job}" / "excerpt.txt"
    rec = json.loads((path.parent / "receipt.json").read_bytes())
    excerpt = evidence(path)
    ensure(rec["job_id"] == job and rec["url"].endswith(f"/actions/jobs/{job}/logs"), "Wrong job")
    indexes = rec["excerpt_line_numbers"]
    ensure(indexes == sorted(set(indexes)) and len(indexes) == len(excerpt.splitlines()) and
           indexes[-1] <= rec["full_line_count"], "Invalid console line numbers")
    if full_logs:
        original = (full_logs / f"{job}.txt").read_bytes()
        ensure(hashlib.sha256(original).hexdigest() == rec["full_decoded_utf8_sha256"],
               f"Full console hash differs for {job}")
        lines = original.decode("utf-8").splitlines(keepends=True)
        ensure("".join(lines[n - 1] for n in indexes).encode() == excerpt, "Excerpt differs from original")
    return re.sub(r"\x1b\[[0-9;]*m", "", excerpt.decode("utf-8"))


def graph(case, repo, sha, package, expected):
    folder = case / sha
    manifest = evidence(folder / "package/source.json")
    lock = data(folder / "package-lock/source.json")
    rows, _, summary = reconstruct(json.loads(manifest), lock, {
        "repo_id": repo, "snapshot_id": f"{repo}@{sha}", "commit_sha": sha})
    nodes = [r for r in rows if r["package_name"] == package]
    ensure(summary["status"] == "resolved" and nodes and all(r["is_direct"] == "false"
           and r["registry_eligible"] == "true" and r["installed_version"] == expected for r in nodes),
           f"Expected only reachable indirect {package}@{expected} in {sha}")
    locs = {r["child_location"] for r in nodes}
    # Check every named lockfile copy, including a copy unreachable from the reconstructed root.
    lock_locs = {p for p, record in lock["packages"].items() if p and
                 (record.get("name") or p.rsplit("node_modules/", 1)[-1]) == package}
    ensure(lock_locs == locs, "Unexpected or unreachable lockfile copies of target package")
    return min((r["dependency_path"] for r in nodes), key=len), len(locs), manifest


def inspect_job(spec, case, sha, number, full_logs):
    runs = data(case / sha / "runs/source.json")["workflow_runs"]
    for r in runs:
        jobs_path = case / sha / str(r["id"]) / "jobs/source.json"
        if not jobs_path.is_file():
            continue
        job = next((j for j in data(jobs_path)["jobs"] if j["id"] == number), None)
        if job:
            break
    else:
        raise ValueError(f"Missing job {number}")
    audit_failure = spec.audit_failed_at_baseline and number == spec.jobs[0]
    conclusion = "failure" if audit_failure else "success"
    ensure(r["event"] == "push" and r["head_sha"] == sha and r["conclusion"] == conclusion and
           r["head_branch"] in ("master", "main") and job["run_id"] == r["id"] and
           job["status"] == "completed" and job["conclusion"] == conclusion, "CI revision or outcome differs")
    steps = {s["name"]: s["conclusion"] for s in job["steps"]}
    ensure(all(steps.get(step) == "success" for step in spec.steps), "Missing successful gate")
    workflow = evidence(jobs_path.parents[1] / "workflow/workflow.yml")
    log = console(case, number, full_logs)
    if spec.audit_failed_at_baseline:
        invocation = data(jobs_path.parents[1] / "invocation/source.json")
        reference, = invocation["referenced_workflows"]
        ensure(reference["path"] in workflow.decode() and reference["sha"] in log,
               "Console and invocation do not pin the same shared workflow")
        workflow += evidence(jobs_path.parents[1] / "resolved-workflow/workflow.yml")
        ensure(steps["Audit packages"] == conclusion and
               ({name for name, value in steps.items() if value == "failure"} ==
                ({"Audit packages"} if audit_failure else set())), "Unexpected audit or additional failed step")
        ensure("##[group]Run npm audit --audit-level=high" in log and
               (not audit_failure or (spec.advisory in log and "Process completed with exit code 1" in log)),
               "Missing matched audit evidence")
    ensure(re.search(r"Z " + sha + r"$", log, re.M), f"Console does not show checked-out SHA {sha}")
    for command in spec.commands:
        ensure(command in workflow.decode() and f"##[group]Run {command}\n" in log, f"Missing {command}")
    ensure(re.search(r"added \d+ packages", log), "No console evidence of actual installation")
    for count in spec.counts:
        ensure(count in log, f"Test summary absent: {count}")
    compiler = r"ncc: Compiling file index\.js into ESM" if spec.audit_failed_at_baseline else r"webpack [\d.]+ compiled successfully"
    ensure(len(re.findall(compiler, log)) == spec.compiled, "Unexpected compiler result")
    if spec.repo == "mozilla/pdf.js":
        ensure("Finished 'generic-legacy'" in log and "Finished 'lib-legacy'" in log, "Missing build targets")
    return r, job, workflow


def review(spec, full_logs):
    case = STUDY / "cases" / spec.repo / str(spec.number)
    evidence(case / "pr/page.html")
    pr = metadata(case / "pr/page.html")
    ensure(pr["number"] == spec.number and pr["state"].lower() == "merged", "PR identity or state differs")
    landed = data(case / "landed/source.json")["payload"]["commitRoute"]
    original = data(case / "head/source.json")["payload"]["commitRoute"]["commit"]
    head = landed["commit"]["oid"]
    base = landed["commit"]["parents"][0]
    entries = landed["diffEntryData"]
    paths = sorted({d["path"] for d in entries})
    ensure(pr["mergeCommitSha"] == head and pr["headSha"] == original["oid"] and
           landed["headerInfo"]["filesChanged"] == len(paths) and "package-lock.json" in paths,
           "Missing or unexpected landed diff")
    if spec.audit_failed_at_baseline:
        ensure(all(p == "package-lock.json" or p.startswith(("dist/", ".licenses/npm/")) for p in paths),
               "Unexpected source, suite or workflow changes")
    else:
        ensure(paths == ["package-lock.json"] and not landed["moreDiffsToLoad"], "Unexpected additional changes")
    loaded = [e for e in entries if "oldOid" in e or "newOid" in e]
    ensure(loaded and all(e.get("oldOid") == base and e.get("newOid") == head for e in loaded),
           "Diff does not compare the first parent")
    advisory = data(STUDY / "advisories" / spec.advisory / "advisory.json")
    ranges = npm_intervals(advisory, spec.package)
    ensure(advisory["id"] == spec.advisory and matching_fixes(spec.old, ranges) and
           not matching_fixes(spec.new, ranges) and advisory["published"] <= pr["mergedTime"],
           "Advisory does not justify this removal as of merge")
    bot_job = next(j for f in case.glob("bot-run-*/source.json") for j in data(f)["jobs"] if j["id"] == spec.bot_job)
    bot = console(case, spec.bot_job, full_logs)
    for marker in (f"Starting security update job for {spec.repo}", f"Submitting {spec.package} pull request",
                   f"created | {spec.package} ( from {spec.old} to {spec.new} )"):
        ensure(marker in bot, "Missing Dependabot security trigger or update linkage")
    before_path, old_count, before_manifest = graph(case, spec.repo, base, spec.package, spec.old)
    after_path, new_count, after_manifest = graph(case, spec.repo, head, spec.package, spec.new)
    ensure(before_manifest == after_manifest, "Package manifest differs")
    before, after = [inspect_job(spec, case, sha, job, full_logs)
                     for sha, job in zip((base, head), spec.jobs)]
    ensure(before[0]["workflow_id"] == after[0]["workflow_id"] and before[1]["name"] == after[1]["name"]
           and before[2] == after[2], "Jobs do not exercise the same workflow and matrix cell")
    url = f"https://github.com/{spec.repo}"
    return dict(repo=spec.repo, pr=spec.number, pr_url=f"{url}/pull/{spec.number}", merged_at=pr["mergedTime"],
                pr_parent_sha=original["parents"][0], pr_head_sha=pr["headSha"], baseline_sha=base, landed_sha=head,
                ci_contrast="first-parent and landed default-branch push", changed_files=" | ".join(paths),
                package=spec.package, old=spec.old, new=spec.new, advisory=spec.advisory,
                osv_published=advisory["published"], advisory_url=f"https://osv.dev/vulnerability/{spec.advisory}",
                security_job=f"{url}/actions/runs/{bot_job['run_id']}/job/{spec.bot_job}",
                before_dependency_path=before_path, after_dependency_path=after_path,
                before_installations=old_count, after_installations=new_count, affected_after=0,
                workflow=before[0]["name"], job=before[1]["name"], workflow_sha256=hashlib.sha256(before[2]).hexdigest(),
                baseline_job=f"{before[0]['html_url']}/job/{spec.jobs[0]}",
                landed_job=f"{after[0]['html_url']}/job/{spec.jobs[1]}", commands=" | ".join(spec.commands),
                test_output_each_side=" | ".join(spec.counts), successful_compiles_each_side=spec.compiled,
                install="pass", build="pass" if spec.compiled else "unobserved", tests="pass",
                baseline_workflow=before[0]["conclusion"], landed_workflow=after[0]["conclusion"],
                baseline_failed_step="Audit packages" if spec.audit_failed_at_baseline else "",
                advisory_removed="yes", outcome=("verified_gates_baseline_audit_failed" if spec.audit_failed_at_baseline
                else "verified_success" if spec.compiled else "partial_install_test"),
                console_evidence="historical output excerpts with SHA-256 of full decoded consoles",
                evidence_directory=str(case.relative_to(ROOT)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full-logs", type=Path, help="Optionally verify fresh decoded UTF-8 job logs named <jobID>.txt")
    args = parser.parse_args()
    rows = [review(spec, args.full_logs) for spec in CASES]
    out = STUDY / "reviews.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} revision pairs verified: {sum(r['outcome']=='verified_success' for r in rows)} whole-workflow success pairs, "
          f"{sum(r['outcome']=='verified_gates_baseline_audit_failed' for r in rows)} passing build/test pairs with baseline audit failure.")


if __name__ == "__main__":
    main()
