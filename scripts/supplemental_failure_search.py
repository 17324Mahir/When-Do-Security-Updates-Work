"""Screen closed Dependabot PRs with a failing status in a separate, out-of-window study."""
import csv
import json
import re
from urllib.parse import urlencode

from collect_repositories import ROOT, Unavailable, capture, write_csv

SOURCE = ROOT / "data/supplemental/failure_search"
DATE_RANGE = "2025-01-01..2026-11-22"


def search():
    with (ROOT / "data/audit/cohort.csv").open() as f:
        cohort = [r["repo_id"] for r in csv.DictReader(f)]
    queries, leads = [], []
    for offset in range(0, len(cohort), 4):
        group = cohort[offset:offset + 4]
        query = (" ".join("repo:" + repo for repo in group) +
                 " is:pr is:unmerged is:closed status:failure author:app/dependabot closed:" + DATE_RANGE)
        url = "https://api.github.com/search/issues?" + urlencode(
            {"q": query, "per_page": 100, "sort": "updated", "order": "desc"})
        folder = SOURCE / "search" / str(offset)
        row = {"query": query, "total": "", "captured": "", "complete": "", "receipt": "", "error": ""}
        try:
            path, _ = capture(folder, "response.json", url)
        except Unavailable as error:
            row["error"] = str(error)
        else:
            data = json.loads(path.read_bytes())
            pages = [(path, data)]
            for page in range(2, min(10, (data["total_count"] + 99) // 100) + 1):
                try:
                    extra, _ = capture(folder / f"page-{page}", "response.json", f"{url}&page={page}")
                except Unavailable as error:
                    row["error"] = str(error)
                    break
                pages.append((extra, json.loads(extra.read_bytes())))
            hits = {item["id"]: (source, item) for source, page in pages for item in page["items"]}
            row.update(total=data["total_count"], captured=len(hits),
                       complete=str(not any(page["incomplete_results"] for _, page in pages)
                                    and data["total_count"] == len(hits)).lower(),
                       receipt=str((folder / "receipt.json").relative_to(ROOT)))
            for path, item in hits.values():
                if item.get("pull_request", {}).get("merged_at"):
                    continue
                title = item["title"]
                match = re.search(r"\b(?:bump|upgrade) ([\w@/.-]+) from (\d[\w.+-]*) to (\d[\w.+-]*)", title, re.I)
                leads.append({"repo_id": item["repository_url"].split("/repos/")[1], "pr": item["number"],
                              "title": title, "package": match[1] if match else "",
                              "old_version": match[2] if match else "", "target_version": match[3] if match else "",
                              "url": item["html_url"], "raw": str(path.relative_to(ROOT))})
        print(offset, row["total"], row["error"], flush=True)
        queries.append(row)
    write_csv(SOURCE / "queries.csv", list(queries[0]), queries)
    write_csv(SOURCE / "leads.csv", "repo_id pr title package old_version target_version url raw".split(), leads)


if __name__ == "__main__":
    search()
