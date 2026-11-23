"""Archive a pull request and its exact before/after snapshots and CI metadata."""
import argparse
import csv
import json
import re

from collect_repositories import ROOT, Unavailable, capture


def read_capture(folder, filename, url, absent=False):
    path, receipt = capture(folder, filename, url, allow_absent=absent)
    if receipt["http_status"] == 404:
        return None
    return json.loads(path.read_bytes())


def first_parent_evidence(raw, repo, baseline, cohort):
    """Establish a positive ancestry link using published commit pages when available."""
    ref = baseline
    for distance in range(13):
        if ref == cohort:
            print("Cohort is on first-parent chain, distance", distance, flush=True)
            return
        if distance == 12:
            break
        doc = read_capture(raw / "ancestry-pages" / ref, "commit.json",
                           f"https://github.com/{repo}/commit/{ref}.json")
        commit = doc["payload"]["commitRoute"]["commit"]
        if commit["oid"] != ref:
            raise ValueError("Commit page identifies a different revision")
        if not commit["parents"]:
            break
        ref = commit["parents"][0]
    print("Cohort ancestry unresolved by bounded first-parent traversal", flush=True)


def collect(repo, number, web_evidence=False):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or number <= 0:
        raise ValueError("Pass a GitHub owner/repository and a positive PR number")
    api = f"https://api.github.com/repos/{repo}"
    raw = ROOT / "data/raw/github" / repo / f"pr-{number}"
    pr = read_capture(raw / "pull", "pull.json", f"{api}/pulls/{number}")
    head = pr["head"]["sha"]
    if pr["commits"] == 1 and web_evidence:
        doc = read_capture(raw / "head-commit-page", "commit.json", f"https://github.com/{repo}/commit/{head}.json")
        commit = doc["payload"]["commitRoute"]["commit"]
        if commit["oid"] != head or len(commit["parents"]) != 1:
            raise ValueError("Expected one unambiguous base/head pair")
        baseline = commit["parents"][0]
    elif pr["commits"] == 1:
        history = read_capture(raw / "pr-commits", "commits.json", f"{api}/pulls/{number}/commits?per_page=100")
        if len(history) != 1 or history[0]["sha"] != head or len(history[0]["parents"]) != 1:
            raise ValueError("Expected one unambiguous base/head pair")
        baseline = history[0]["parents"][0]["sha"]
    else:
        compare = read_capture(raw / "candidate-merge-base", "compare.json",
                               f"{api}/compare/{pr['base']['sha']}...{head}?per_page=1")
        baseline = compare["merge_base_commit"]["sha"]
    print("Snapshot pair", baseline, head, flush=True)
    for ref in (baseline, head):
        for filename in ("package.json", "package-lock.json"):
            url = f"https://raw.githubusercontent.com/{repo}/{ref}/{filename}"
            capture(raw / ref / filename.removesuffix(".json"), filename, url, allow_absent=True)
    capture(raw / "patch", "pull.patch", f"https://github.com/{repo}/pull/{number}.patch")
    capture(raw / "pr-checks-page", "checks.html", f"https://github.com/{repo}/pull/{number}/checks")
    with (ROOT / "data/processed/repositories.csv").open() as inventory:
        cohort = next((row["commit_sha"] for row in csv.DictReader(inventory)
                       if row["repo_id"] == repo and row["commit_sha"]), None)
    if cohort and cohort != baseline and web_evidence:
        first_parent_evidence(raw, repo, baseline, cohort)
    elif cohort and cohort != baseline:
        # A non-first page omits the combined file diff. The comparison summary includes ancestry.
        comparison = read_capture(raw / "cohort-ancestry", "compare.json",
                                  f"{api}/compare/{cohort}...{baseline}?per_page=1&page=2")
        print("Cohort vs PR baseline", comparison["status"], comparison["ahead_by"],
              comparison["behind_by"], flush=True)
    if web_evidence:
        print("Public PR checks page archived; per-commit CI API requests deferred", flush=True)
        return
    for ref in (baseline, head):
        endpoints = {"checks": f"commits/{ref}/check-runs?filter=all&per_page=100",
                     "status": f"commits/{ref}/status?per_page=100",
                     "actions": f"actions/runs?head_sha={ref}&per_page=100"}
        for key, endpoint in endpoints.items():
            try:
                data = read_capture(raw / ref / key, key + ".json", f"{api}/{endpoint}")
                if key == "actions":
                    for run in data["workflow_runs"]:
                        run_id = run["id"]
                        read_capture(raw / ref / f"jobs-{run_id}", "jobs.json",
                                     f"{api}/actions/runs/{run_id}/jobs?filter=all&per_page=100")
                print(ref[:12], key, "retrieved", flush=True)
            except Unavailable as exc:
                print(exc, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo")
    parser.add_argument("pr", type=int)
    parser.add_argument("--web-evidence", action="store_true",
                        help="Use public commit pages for the single-commit ancestry check and archive the PR checks page")
    args = parser.parse_args()
    collect(args.repo, args.pr, args.web_evidence)
