"""Freeze and verify a Git parent chain from the candidate baseline to the cohort commit."""
import argparse
import base64
from collections import deque
import gzip
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from collect_repositories import ROOT, utc_now, write_csv
from review_pilot_prs import RAW, PROC, AUDIT, csv_rows


def git(repo, *args):
    return subprocess.check_output(["git","-C",str(repo),*args])


def verify(path, start, end):
    obj=json.loads(gzip.decompress(path.read_bytes()))
    expected=end
    if obj["start"]!=start or obj["end"]!=end: raise ValueError("Unexpected pair")
    for item in obj["chain"]:
        raw=base64.b64decode(item["commit"])
        header=b"commit "+str(len(raw)).encode()+b"\0"
        if hashlib.sha1(header+raw).hexdigest()!=expected: raise ValueError("Git object hash mismatch")
        parents=re.findall(rb"^parent ([0-9a-f]{40})$",raw.split(b"\n\n",1)[0],re.M)
        if item["parent"].encode() not in parents: raise ValueError("Invalid parent link")
        expected=item["parent"]
    if expected!=start:raise ValueError("Incomplete ancestry")
    return len(obj["chain"])


def freeze(repo, start, end, path):
    history=git(repo,"rev-list","--ancestry-path","--parents",start+".."+end).decode().splitlines()
    graph={line.split()[0]:line.split()[1:] for line in history}
    queue=deque([end]); child={end:None}
    while queue and start not in child:
        v=queue.popleft()
        for parent in graph.get(v,[]):
            if parent not in child:
                child[parent]=v;queue.append(parent)
    if start not in child:
        raise ValueError("Cohort commit is outside the candidate DAG")
    chain=[]
    v=start
    while child[v] is not None:
        new=child[v]
        chain.append({"parent":v,"commit":base64.b64encode(git(repo,"cat-file","commit",new)).decode()})
        v=new
    data={"start":start,"end":end,"collected_at":utc_now(),"chain":list(reversed(chain))}
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as f:f.write(gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0))


def main(cache):
    inventory={r["repo_id"]:r["commit_sha"] for r in csv_rows(PROC/"repositories.csv")}
    out=[]
    for case in csv_rows(AUDIT/"historical_pr_screen.csv"):
        if not case["review_kind"].startswith("2024 candidate with matching"):continue
        repo=case["repo_id"];start=inventory[repo];end=case["base_sha"];num=case["pr_number"]
        path=RAW/repo/num/"lineage.json.gz"
        try:
            if not path.exists(): freeze(cache/repo.replace("/","--"),start,end,path)
            distance=verify(path,start,end);status="verified";reason=""
        except (ValueError,FileNotFoundError,subprocess.CalledProcessError) as e:
            distance="";status="unresolved";reason=str(e)
        out.append(dict(repo_id=repo,pr_number=num,cohort_sha=start,base_sha=end,ancestry=status,
                        distance=distance,object_chain=str(path.relative_to(ROOT)) if path.is_file() else "",notes=reason))
    write_csv(AUDIT/"candidate_pr_lineage.csv","repo_id pr_number cohort_sha base_sha ancestry distance object_chain notes".split(),out)
    print([(r["repo_id"],r["pr_number"],r["ancestry"],r["distance"]) for r in out])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--git-cache",type=Path,default=Path(tempfile.gettempdir())/"thesis-lock-history-git")
    main(parser.parse_args().git_cache)
