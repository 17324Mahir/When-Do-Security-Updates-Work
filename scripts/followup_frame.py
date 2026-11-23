"""Freeze the organization repository lists from metadata alone, before PR enumeration."""
import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from collect_repositories import ROOT, utc_now
from recent_console import read_github

OUT = ROOT / 'data/followup'

def public_org(org, offline):
    result = []
    for page in range(1, 100):
        route = f'orgs/{org}/repos?type=public&sort=full_name&direction=asc&per_page=100&page={page}'
        raw = read_github(OUT/'frame'/org/str(page), route, offline)
        batch = json.loads(raw)
        result.extend(batch)
        if len(batch) < 100:
            break
    options = [r for r in result if r['owner']['login'].lower()==org and not any(r[x] for x in ('private','archived','disabled','fork'))
               and r['language'] in ('JavaScript','TypeScript')]
    return [r['full_name'] for r in sorted(options,key=lambda r:(-r['stargazers_count'],r['full_name'].lower()))[:15]]

def main(offline):
    rule_path = OUT/'frame/rule.json'
    rule = json.loads(rule_path.read_bytes())
    rules = OUT/'frame/eligibility.txt'
    with ThreadPoolExecutor(max_workers=3) as workers:
        groups = list(workers.map(lambda org:public_org(org,offline),rule['organizations']))
    repositories = [name for names in groups for name in names]
    payload = dict(**rule, repositories=repositories,repository_count=len(repositories),
                   rules_sha256=hashlib.sha256(rules.read_bytes()).hexdigest())
    path = OUT/'protocol.json'
    if path.is_file():
        frozen = json.loads(path.read_bytes())
        if {k:v for k,v in frozen.items() if k!='frozen_at_utc'} != payload:
            raise ValueError('Frame differs from the frozen protocol')
    else:
        payload['frozen_at_utc']=utc_now()
        path.write_text(json.dumps(payload,indent=2)+'\n')
    print('Frozen', len(repositories), 'repositories:', [len(names) for names in groups])
    print('Protocol SHA-256',hashlib.sha256(path.read_bytes()).hexdigest())

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline',action='store_true')
    main(parser.parse_args().offline)
