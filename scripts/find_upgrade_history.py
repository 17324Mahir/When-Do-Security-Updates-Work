"""Search a fixed follow-up year for published package names in PR titles and commit messages."""
import csv
import hashlib
import json
import time
from collections import defaultdict
from urllib.parse import urlencode

from collect_repositories import ROOT, Unavailable, capture, write_csv


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def search():
    grouped = defaultdict(lambda: defaultdict(list))
    for row in read_csv(ROOT / "data/processed/vulnerabilities.csv"):
        grouped[row["package_name"]][row["repo_id"]].append(row["instance_id"])
    searches, leads = [], []
    last_call = 0.0
    for name, repo_instances in sorted(grouped.items()):
        repos = " ".join("repo:" + repo for repo in sorted(repo_instances))
        for kind, filter_text in [("issues", "is:pr in:title created:2024-01-01..2024-12-31"),
                                  ("commits", "committer-date:2024-01-01..2024-12-31")]:
            query = f'{repos} {filter_text} "{name}"'
            sort = "created" if kind == "issues" else "committer-date"
            url = f"https://api.github.com/search/{kind}?" + urlencode(
                {"q": query, "per_page": 100, "sort": sort, "order": "asc"})
            directory = ROOT / "data/raw/github/history_search" / hashlib.sha256(url.encode()).hexdigest()[:20]
            result = dict(package_name=name, query_type=kind, query=query, url=url,
                          status="pending", total_count="", captured="", receipt="")
            searches.append(result)
            if not directory.is_dir():
                time.sleep(max(0, 7.0 - (time.monotonic() - last_call)))
                last_call = time.monotonic()
            try:
                path, _ = capture(directory, "response.json", url)
            except Unavailable as exc:
                print(exc, flush=True)
                continue
            doc = json.loads(path.read_bytes())
            items = doc["items"]
            result.update(total_count=doc["total_count"], captured=len(items),
                          status="partial" if doc["incomplete_results"] or len(items) < doc["total_count"] else "complete",
                          receipt=str((directory / "receipt.json").relative_to(ROOT)))
            for item in items:
                if kind == "issues":
                    repo = item["repository_url"].split("/repos/", 1)[1]
                    ref = str(item["number"])
                    title = item["title"]
                else:
                    repo = item["repository"]["full_name"]
                    ref = item["sha"]
                    title = item["commit"]["message"].splitlines()[0]
                if repo not in repo_instances:
                    continue
                leads.append(dict(repo_id=repo, package_name=name, source=kind, reference=ref,
                                  title=title, url=item["html_url"],
                                  candidate_instance_ids="|".join(sorted(repo_instances[repo])),
                                  raw_path=str(path.relative_to(ROOT))))
            print(name, kind, result["status"], len(items), flush=True)
    write_csv(ROOT / "data/audit/history_searches.csv",
              "package_name query_type query url status total_count captured receipt".split(), searches)
    write_csv(ROOT / "data/audit/history_leads.csv",
              "repo_id package_name source reference title url candidate_instance_ids raw_path".split(), leads)


if __name__ == "__main__":
    search()
