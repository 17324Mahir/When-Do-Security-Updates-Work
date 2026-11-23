"""Recover the initial revision from PR metadata before inspecting any integration jobs."""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
import subprocess
from pathlib import Path

from collect_repositories import ROOT, utc_now, write_csv
from recent_console import read_github
OUT = ROOT/'data/followup/lineage'
QUERY = """
query($owner:String!, $repo:String!, $pr:Int!) {
  repository(owner:$owner,name:$repo) { pullRequest(number:$pr) {
    number createdAt url headRefName headRefOid
    commits(first:1) {totalCount nodes {commit {oid committedDate parents(first:2){nodes{oid}} messageHeadline}}}
    timelineItems(first:100,itemTypes:[HEAD_REF_FORCE_PUSHED_EVENT]) {
      totalCount nodes { ... on HeadRefForcePushedEvent {createdAt beforeCommit{oid committedDate} afterCommit{oid}} }
    }
  } }
}"""

def lineage(row,offline):
    owner,name=row['repo'].split('/')
    num=str(row['pr'])
    folder=OUT/owner/name/num
    file=folder/'timeline.json'
    if not file.exists():
        if offline: raise FileNotFoundError(file)
        raw=subprocess.check_output(['gh','api','graphql','-f','query='+QUERY,'-f','owner='+owner,
             '-f','repo='+name,'-F','pr='+num])
        payload=json.loads(raw)
        if payload.get('errors'): raise RuntimeError(payload['errors'])
        folder.mkdir(parents=True,exist_ok=True)
        file.write_bytes(raw)
        (folder/'timeline-receipt.json').write_text(json.dumps(dict(sha256=hashlib.sha256(raw).hexdigest(),
             url='https://api.github.com/graphql',repository=row['repo'],number=num,
             query_sha256=hashlib.sha256(QUERY.encode()).hexdigest(),retrieved_at=utc_now()),indent=2)+'\n')
    raw=file.read_bytes()
    receipt=json.loads((folder/'timeline-receipt.json').read_bytes())
    assert receipt['sha256']==hashlib.sha256(raw).hexdigest() and receipt['query_sha256']==hashlib.sha256(QUERY.encode()).hexdigest()
    p=json.loads(raw)['data']['repository']['pullRequest']
    assert p['url'].casefold()==f"https://github.com/{row['repo']}/pull/{num}".casefold()
    first=p['commits']['nodes'][0]['commit']
    events=p['timelineItems']
    original=first
    status='initial_commits_list'
    if events['totalCount']:
        event=events['nodes'][0]
        before=event['beforeCommit']
        status='earliest_force_push_prior_head'
        if before:
            source=json.loads(read_github(folder/'pre-rewrite',f"repos/{row['repo']}/commits/{before['oid']}",offline))
            original=dict(oid=source['sha'],committedDate=source['commit']['committer']['date'],
                          parents={'nodes':source['parents']},messageHeadline=source['commit']['message'].splitlines()[0])
        else:
            original=None
            status='opening_head_unavailable'
    return dict(repo=row['repo'],pr=num,created_at=p['createdAt'],head_sha=p['headRefOid'],first_listed=first['oid'],
                force_pushes=events['totalCount'],source=status,opening_sha=original['oid'] if original else '',
                parent=(original['parents']['nodes'][0].get('oid') or original['parents']['nodes'][0].get('sha')) if original and original['parents']['nodes'] else '',
                commit_time=original['committedDate'] if original else '',heading=original['messageHeadline'] if original else '')

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('input',type=Path);cli.add_argument('--output',type=Path);cli.add_argument('--offline',action='store_true')
    args=cli.parse_args()
    with args.input.open() as f: rows=list(csv.DictReader(f))
    with ThreadPoolExecutor(max_workers=4) as workers: data=list(workers.map(lambda r:lineage(r,args.offline),rows))
    write_csv(args.output or OUT/'revision_candidates.csv',list(data[0]),data)
    print(len(data),'chronologies with',sum(bool(r['force_pushes']) for r in data),'rewritten branches')

if __name__=='__main__': main()
