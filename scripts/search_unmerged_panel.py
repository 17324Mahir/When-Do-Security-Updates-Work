"""Audit closed, unmerged PRs that mention a panel package in the title across the frozen cohort."""
import argparse
import csv
import hashlib
import json
import time
from urllib.parse import urlencode

from collect_repositories import ROOT, Unavailable, capture, write_csv


def load(path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def search():
    root = ROOT / "data"
    cohorts = [r["repo_id"] for r in load(root / "audit/cohort.csv")]
    packages = sorted(r["package_name"] for r in load(root / "processed/advisories.csv"))
    searches, leads = [], {}
    for package in packages:
        # GitHub permits a limited query length. Keep all groups below that limit.
        prefix = f'is:pr is:unmerged is:closed closed:2024-01-01..2024-12-31 in:title "{package}"'
        groups = []
        for repo in cohorts:
            if not groups or len(prefix + " " + " ".join("repo:" + name for name in groups[-1] + [repo])) > 245:
                groups.append([])
            groups[-1].append(repo)
        for group in groups:
            terms = prefix + " " + " ".join("repo:" + name for name in group)
            q = urlencode({"q": terms, "per_page": 100, "sort": "created", "order": "asc"})
            url = "https://api.github.com/search/issues?" + q
            raw = root / "raw/github/unmerged-panel/search" / hashlib.sha256(url.encode()).hexdigest()[:20]
            row = dict(package_name=package, repositories="|".join(group), query=terms,
                       url=url, state="pending", returned="", total="", raw_path="")
            try:
                if not (raw / "receipt.json").exists():
                    time.sleep(6.2)
                path, receipt = capture(raw, "response.json", url)
                result = json.loads(path.read_bytes())
            except Unavailable as e:
                row["state"] = str(e)
            else:
                hits = result["items"]
                row.update(state="complete" if len(hits) == result["total_count"] and not result["incomplete_results"]
                           else "truncated", returned=len(hits), total=result["total_count"], raw_path=str(path.relative_to(ROOT)))
                for issue in hits:
                    repo = issue["html_url"].split("github.com/")[1].split("/pull/")[0]
                    if repo.lower() not in {r.lower() for r in group} or issue["state"] != "closed" or issue["pull_request"].get("merged_at"):
                        raise ValueError("Search returned an out-of-scope PR")
                    key = repo, issue["number"], package
                    leads[key] = dict(repo_id=repo, pr_number=issue["number"], package_name=package,
                                      title=issue["title"], author=issue["user"]["login"],
                                      opened=issue["created_at"], closed=issue["closed_at"], url=issue["html_url"], search_source=row["raw_path"])
                print(package, group[0], row["state"], len(hits), flush=True)
            searches.append(row)
            write_csv(root / "audit/unmerged_panel_searches.csv",
                      "package_name repositories query url state returned total raw_path".split(), searches)
            write_csv(root / "audit/unmerged_panel_leads.csv",
                      "repo_id pr_number package_name title author opened closed url search_source".split(), leads.values())


if __name__ == "__main__":
    search()
