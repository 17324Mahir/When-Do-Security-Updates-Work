"""Find candidate parent updates and reversions missed by advisory-package title searches."""
import csv
import hashlib
import json
import re
import time
from collections import defaultdict
from urllib.parse import urlencode

from collect_repositories import ROOT, capture, write_csv, Unavailable
from review_pilot_prs import csv_rows

AUDIT=ROOT/"data/audit"
PROC=ROOT/"data/processed"
WINDOW="2024-01-01..2024-12-31"


def source_queries(repo):
    yield "closed_unmerged", "issues", f"repo:{repo} is:pr is:unmerged is:closed closed:{WINDOW}"
    yield "revert_mentions", "commits", f'repo:{repo} "revert" committer-date:{WINDOW}'


def terms():
    ranges=defaultdict(set)
    found=csv_rows(PROC/"vulnerabilities.csv")
    for p in csv_rows(PROC/"candidate_paths.csv"):
        ranges[p["repo_id"]].add(p["package_name"])
        for entries in json.loads(p["parent_constraints"]).values():
            for entry in entries:
                ranges[p["repo_id"]].add(entry["parent_name"])
    for r in found:
        path=json.loads(r["dependency_path"])
        ranges[r["repo_id"]].update(v.rsplit("@",1)[0] for v in path[1:])
    return ranges


def main():
    ledgers, leads = [], {}
    for repo, packages in sorted(terms().items()):
        for kind, endpoint, query in source_queries(repo):
            for page in range(1,11):
                u="https://api.github.com/search/"+endpoint+"?"+urlencode({"q":query,"per_page":100,"page":page,"sort":"created" if endpoint=="issues" else "committer-date","order":"asc"})
                d=ROOT/"data/raw/github/unmerged-panel/enriched"/hashlib.sha256(u.encode()).hexdigest()[:20]
                if not (d/"receipt.json").exists():
                    time.sleep(6.5)
                row=dict(repo_id=repo,search_kind=kind,page=page,url=u,returned="",total="",status="pending",raw_path="")
                ledgers.append(row)
                try:
                    p,_=capture(d,"response.json",u)
                except Unavailable as e:
                    row["status"]=str(e)
                    break
                j=json.loads(p.read_bytes());items=j["items"];total=j["total_count"]
                status="partial" if j["incomplete_results"] or total>1000 else "complete response"
                row.update(status=status,total=total,returned=len(items),raw_path=str(p.relative_to(ROOT)))
                for item in items:
                    title=item["title"] if endpoint=="issues" else item["commit"]["message"].splitlines()[0]
                    package_matches=sorted(n for n in packages if re.search(r"(?<![\w/@.-])"+re.escape(n)+r"(?![\w/.-])",title,re.I))
                    body=item.get("body") or ""
                    author=(item.get("user") or item.get("author") or {}).get("login","")
                    topic=re.search(r"\b(?:devDependencies|dependenc(?:ies|y)|deps|npm audit|security|lockfile|package-lock)\b",title,re.I)
                    security=re.search(r"npm audit|GHSA-|security (?:issue|vulnerabilit|fix|alert|report)|vulnerabilit",body[:4000],re.I)
                    security_note=security[0] if security and not author.lower().endswith("[bot]") else ""
                    address=item["html_url"]
                    if endpoint=="issues" and not package_matches and not topic and not security_note:
                        continue
                    leads[kind,address]=dict(repo_id=repo,search_kind=kind,title=title,url=address,
                                             author=author,body_security_term=security_note,
                                             packages="|".join(package_matches),topic=topic[0] if topic else "",
                                             source=row["raw_path"])
                if len(items)<100 or page*100>=total:break
            write_csv(AUDIT/"failure_lead_searches.csv","repo_id search_kind page url returned total status raw_path".split(),ledgers)
            write_csv(AUDIT/"failure_leads.csv","repo_id search_kind title url author packages topic body_security_term source".split(),leads.values())
            print(repo,kind,"pages",page,"leads",sum(r["repo_id"]==repo and r["search_kind"]==kind for r in leads.values()),flush=True)


if __name__=="__main__":
    main()
