"""Check whether each package-name commit lead actually changed that package in the root lock."""
import json
from collections import Counter

from collect_repositories import ROOT, Unavailable, capture, write_csv
from find_upgrade_history import read_csv
from reconstruct_graph import package_name


def versions(repo, sha, name):
    url = f"https://raw.githubusercontent.com/{repo}/{sha}/package-lock.json"
    folder = ROOT / "data/raw/github" / repo / "history-locks" / sha
    path, receipt = capture(folder, "package-lock.json", url, allow_absent=True)
    if receipt["http_status"] == 404:
        return None
    lock = json.loads(path.read_bytes())
    if lock.get("lockfileVersion") not in {2, 3}:
        return None
    return Counter(entry.get("version", "") for loc, entry in lock["packages"].items()
                   if loc and package_name(loc, entry) == name)


def screen():
    output = []
    for lead in read_csv(ROOT / "data/audit/history_leads.csv"):
        if lead["source"] != "commits":
            continue
        repo, sha, name = lead["repo_id"], lead["reference"], lead["package_name"]
        items = json.loads((ROOT / lead["raw_path"]).read_bytes())["items"]
        commit = next(item for item in items if item["sha"] == sha)
        parents = commit["parents"]
        base = parents[0]["sha"] if len(parents) == 1 else ""
        row = dict(repo_id=repo, package_name=name, base_sha=base, head_sha=sha,
                   before="", after="", disposition="multiple parents require review", url=lead["url"])
        output.append(row)
        if not base:
            continue
        try:
            before, after = (versions(repo, ref, name) for ref in (base, sha))
        except Unavailable as exc:
            row["disposition"] = str(exc)
            continue
        if before is None or after is None:
            row["disposition"] = "root lockfile missing or unsupported"
            continue
        row.update(before=json.dumps(before, sort_keys=True), after=json.dumps(after, sort_keys=True),
                   disposition="version distribution changed; review" if before != after
                   else "same locked version distribution")
    write_csv(ROOT / "data/audit/commit_screen.csv",
              "repo_id package_name base_sha head_sha before after disposition url".split(), output)
    for status, count in Counter(r["disposition"] for r in output).items():
        print(count, status)


if __name__ == "__main__":
    screen()
