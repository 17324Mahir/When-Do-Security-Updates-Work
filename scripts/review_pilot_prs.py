"""Inspect exact historical PR revisions using public immutable captures. Run --summarize for offline output."""
import argparse
import csv
import html
import json
import re
from pathlib import Path

from collect_repositories import ROOT, Unavailable, capture, write_csv
from match_advisories import matching_fixes
from reconstruct_graph import reconstruct

RAW = ROOT / "data/raw/github/unmerged-panel"
AUDIT = ROOT / "data/audit"
PROC = ROOT / "data/processed"
FIELDS = ("repo_id pr_number pr_url pr_state created closed candidate_committed_at base_sha head_sha "
          "review_kind matched_instance_ids target_version_changes security_removal "
          "retained_pr_actions_jobs ci_checks ci_statuses ci_workflows resolver_success build_success test_success "
          "historical_label evidence_dir notes").split()


def csv_rows(file):
    with file.open(newline="") as f:
        return list(csv.DictReader(f))


def metadata(path):
    page = path.read_text()
    script = re.search(r'<script[^>]*data-target="react-app.embeddedData"[^>]*>(.*?)</script>', page, re.S)
    return json.loads(script[1])["payload"]["pullRequestsLayoutRoute"]["pullRequest"]


def collect(repo, number, ci=False):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        raise ValueError(repo)
    raw = RAW / repo / str(number)
    pr_url = f"https://github.com/{repo}/pull/{number}"
    page, _ = capture(raw / "pr", "page.html", pr_url)
    pr = metadata(page)
    if pr["number"] != number:
        raise ValueError("PR identity mismatch")
    head = pr["headSha"]
    head_path, _ = capture(raw / "head", "commit.json", f"https://github.com/{repo}/commit/{head}.json")
    commit = json.loads(head_path.read_bytes())["payload"]["commitRoute"]["commit"]
    if commit["oid"] != head:
        raise ValueError("Commit identity mismatch")
    parents = commit["parents"]
    capture(raw / "checks", "page.html", pr_url + "/checks")
    if pr["commitsCount"] == 1 and len(parents) == 1:
        base = parents[0]
    elif pr["baseSha"] in parents:
        base = pr["baseSha"]
    else:
        try:
            p, _ = capture(raw/"merge-base", "source.json",
                           f"https://api.github.com/repos/{repo}/compare/{pr['baseSha']}...{head}?per_page=1&page=2")
            base = json.loads(p.read_bytes())["merge_base_commit"]["sha"]
        except Unavailable as e:
            print(e, flush=True)
            return
    print(repo, number, base, head, commit["committedDate"], flush=True)
    for sha in (base, head):
        for name in ("package.json", "package-lock.json"):
            capture(raw / sha / name.split(".")[0], name,
                    f"https://raw.githubusercontent.com/{repo}/{sha}/{name}", True)
        if ci:
            endpoints = {"ci-checks": f"commits/{sha}/check-runs?filter=all&per_page=100",
                         "ci-status": f"commits/{sha}/status?per_page=100",
                         "ci-runs": f"actions/runs?head_sha={sha}&per_page=100"}
            for path, endpoint in endpoints.items():
                try:
                    capture(raw / sha / path, "source.json", f"https://api.github.com/repos/{repo}/{endpoint}")
                except Unavailable as e:
                    print(e, flush=True)


def read_json(folder):
    return json.loads((folder / "source.json").read_bytes()) if (folder / "source.json").exists() else None


def ci_summary(raw, base, head, kind, key):
    results = []
    for sha in (base, head):
        data = read_json(raw / sha / kind)
        if data is None:
            results.append("unavailable")
        else:
            value = data[key]
            results.append(str(len(value)) if isinstance(value, list) else str(value))
    return "/".join(results)


def graph_versions(repo, folder, sha):
    pairs = []
    for n in ("package", "package-lock"):
        p = folder / sha / n
        if not (p / "receipt.json").exists() or json.loads((p / "receipt.json").read_bytes())["http_status"] != 200:
            return None
        pairs.append(json.loads((p / (n + ".json")).read_bytes()))
    if pairs[1].get("lockfileVersion") not in (2, 3):
        return None
    edges, _, summary = reconstruct(*pairs, {"repo_id": repo, "snapshot_id": repo+"@"+sha, "commit_sha": sha})
    if summary["status"] != "resolved":
        return None
    return {(e["package_name"], e["installed_version"], e["is_direct"]) for e in edges if e["registry_eligible"] == "true"}


def summarize():
    vulns = csv_rows(PROC / "vulnerabilities.csv")
    source = {r["ghsa_id"]: r for r in csv_rows(PROC / "advisories.csv")}
    all_rows = []
    for page in sorted(RAW.glob("*/*/*/pr/page.html")):
        raw = page.parent.parent
        repo = "/".join(raw.relative_to(RAW).parts[:2])
        pr = metadata(page)
        number, head = pr["number"], pr["headSha"]
        row = dict(repo_id=repo, pr_number=number, pr_url=f"https://github.com/{repo}/pull/{number}",
                   pr_state=pr["state"], created=pr["createdTime"], closed=pr.get("closedTime", ""), head_sha=head,
                   review_kind="requires manual pairing", matched_instance_ids="", target_version_changes="",
                   security_removal="UNKNOWN", historical_label="UNKNOWN", evidence_dir=str(raw.relative_to(ROOT)),
                   resolver_success="UNKNOWN", build_success="UNKNOWN", test_success="UNKNOWN", notes="")
        all_rows.append(row)
        if (raw / "checks/page.html").exists():
            s = (raw / "checks/page.html").read_text()
            row["retained_pr_actions_jobs"] = "none listed" if "Workflow runs completed with no jobs" in s else "inspect check page"
        if not (raw / "head/commit.json").exists():
            continue
        commit = json.loads((raw / "head/commit.json").read_bytes())["payload"]["commitRoute"]["commit"]
        date = commit["committedDate"]
        row["candidate_committed_at"] = date
        if pr["commitsCount"] == 1 and len(commit["parents"]) == 1:
            base = commit["parents"][0]
        elif pr["baseSha"] in commit["parents"]:
            base = pr["baseSha"]
        elif read_json(raw/"merge-base"):
            base = read_json(raw/"merge-base")["merge_base_commit"]["sha"]
        else:
            continue
        row["base_sha"] = base
        row["ci_checks"] = ci_summary(raw, base, head, "ci-checks", "total_count")
        row["ci_statuses"] = ci_summary(raw, base, head, "ci-status", "total_count")
        row["ci_workflows"] = ci_summary(raw, base, head, "ci-runs", "total_count")
        before, after = graph_versions(repo,raw,base), graph_versions(repo,raw,head)
        if before is None or after is None:
            row["notes"] = "Root lock missing or candidate graph incomplete."
            continue
        matched, changes, remediation = [], [], []
        for r in vulns:
            if r["repo_id"].lower() != repo.lower():
                continue
            pkg, ver = r["package_name"], r["current_version"]
            if (pkg, ver, "false") not in before:
                continue
            old = {v for n,v,_ in before if n==pkg}
            new = {v for n,v,_ in after if n==pkg}
            if ver in new or old==new:
                continue
            ranges = json.loads(source[r["ghsa_id"]]["archive_ranges"])
            if any("-" in v for v in old | new):
                continue
            matched.append(r["instance_id"])
            change={"advisory":r["ghsa_id"], "package":pkg,"before":sorted(old),"after":sorted(new)}
            if change not in changes:
                changes.append(change)
            remediation.append(not any(matching_fixes(v, ranges) for v in new))
        row["matched_instance_ids"] = "|".join(matched)
        row["target_version_changes"] = json.dumps(changes, separators=(",",":"))
        row["review_kind"] = ("2024 candidate with matching cohort package/version" if "2024-" == date[:5]
                              else "supplemental candidate outside 2024") if matched else "no matching cohort package/version removed"
        row["security_removal"] = ("1" if all(remediation) else "0") if matched else "UNKNOWN"
        row["notes"] = "Match is version-based. Inspect ancestry, intent, and gate evidence before assigning an outcome."
    write_csv(AUDIT/"historical_pr_screen.csv",FIELDS,all_rows)
    print(f"{len(all_rows)} reviewed PR records")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo",nargs="?")
    parser.add_argument("pr",type=int,nargs="?")
    parser.add_argument("--ci",action="store_true")
    parser.add_argument("--summarize", action="store_true")
    args=parser.parse_args()
    if args.repo and args.pr: collect(args.repo,args.pr,args.ci)
    if args.summarize: summarize()
