"""Record lockfile and Actions visibility for dependency-update titles in the recent PR screen."""
import argparse
import csv
import hashlib
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from collect_repositories import ROOT, utc_now, write_csv

OUT = ROOT/'data/recent_round/screen'
# Reviewed from the title screen, before using the PR's CI conclusion.
REVIEW = {
    'RocketChat/Rocket.Chat': {43853}, 'actions/cache': {1804}, 'actions/checkout': {2607},
    'actions/setup-node': {1653,1654}, 'actions/setup-python': {1381}, 'eslint/eslint': {21476},
    'jquery/jquery': {5924,5926,5940}, 'louislam/uptime-kuma': {7781},
    'mochajs/mocha': {6480}, 'semantic-release/semantic-release': {4296},
}


def get(route):
    p=subprocess.run(['gh','api',route],capture_output=True)
    if p.returncode:
        raise RuntimeError(f'GitHub API request failed for {route}: {p.stderr.decode()[:200]}')
    return json.loads(p.stdout),dict(url='https://api.github.com/'+route,sha256=hashlib.sha256(p.stdout).hexdigest())


def capture_review(r,offline):
    repo,num=r['repo_id'],int(r['pr'])
    dest=OUT/'reviews'/repo/f'{num}.json'
    if not dest.exists():
        if offline: raise FileNotFoundError(dest)
        api=f'repos/{repo}'
        pr,r1=get(f'{api}/pulls/{num}')
        files,r2=get(f'{api}/pulls/{num}/files?per_page=100')
        runs,r3=get(f'{api}/actions/runs?head_sha='+pr['head']['sha']+'&per_page=100')
        data=dict(repo=repo,pr=num,pr_url=pr['html_url'],title=pr['title'],head_sha=pr['head']['sha'],
                  merged=pr['merged'],merge_sha=pr.get('merge_commit_sha'),state=pr['state'],
                  files=[x['filename'] for x in files],changed_files=pr['changed_files'],
                  runs=[{k:v[k] for k in ('id','name','event','conclusion','html_url','head_sha')} for v in runs['workflow_runs']],
                  run_count=runs['total_count'])
        encoded=json.dumps(data,sort_keys=True).encode()
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(json.dumps(dict(data=data,projection_sha256=hashlib.sha256(encoded).hexdigest(),
                                   source_receipts=[r1,r2,r3],captured_at=utc_now()),indent=2)+'\n')
    obj=json.loads(dest.read_bytes())
    d=obj['data']
    assert hashlib.sha256(json.dumps(d,sort_keys=True).encode()).hexdigest()==obj['projection_sha256']
    assert (repo,num)==(d['repo'],d['pr']) and all(x['head_sha']==d['head_sha'] for x in d['runs'])
    workflows=[x for x in d['runs'] if x['event']=='pull_request']
    return dict(repo_id=repo,pr=num,classification='dependency-update title',pr_url=r['pr_url'],head_sha=d['head_sha'],
        pr_state='merged' if d['merged'] else d['state'],root_npm_lock_changed=(
            'yes' if 'package-lock.json' in d['files'] else 'no' if len(d['files'])==d['changed_files'] else 'unknown'),
        actions_pr_workflows=len(workflows),workflow_conclusions='|'.join(sorted(set(x['conclusion'] or 'pending' for x in workflows))),
        evidence=str(dest.relative_to(ROOT)))


def main(offline):
    with (OUT/'leads.csv').open() as f: screen=list(csv.DictReader(f))
    rows=[]; selected=[]
    for r in screen:
        if int(r['pr']) in REVIEW.get(r['repo_id'],set()):
            selected.append(r)
        else:
            rows.append(dict(repo_id=r['repo_id'],pr=r['pr'],pr_url=r['pr_url'],classification='no dependency remediation apparent from title'))
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows.extend(pool.map(lambda r:capture_review(r,offline),selected))
    write_csv(OUT/'triage.csv','repo_id pr classification pr_url head_sha pr_state root_npm_lock_changed actions_pr_workflows workflow_conclusions evidence'.split(),
              sorted(rows,key=lambda r:(r['repo_id'],int(r['pr']))))
    print(len(rows),'unique leads;',len(selected),'candidate dependency titles inspected')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--offline',action='store_true')
    main(p.parse_args().offline)
