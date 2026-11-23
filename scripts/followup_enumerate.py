"""Enumerate PR openings without requesting their CI, merger, or closure state."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from collect_repositories import ROOT, utc_now, write_csv

OUT = ROOT / 'data/followup/discovery'
PROTOCOL = ROOT / 'data/followup/protocol.json'
START = '2026-10-01T00:00:00Z'
END = '2026-11-22T00:00:00Z'
PAGE = 55
# Deposit complete PR text and changed-path preview only for the specified time window.
NODE_FIELDS = """
 number url title body createdAt headRefName author { login }
 commits(first:1) { nodes { commit { oid committedDate message parents(first:1) { nodes { oid } } } } }
 timelineItems(first:1,itemTypes:[HEAD_REF_FORCE_PUSHED_EVENT]) { nodes { ... on HeadRefForcePushedEvent { createdAt beforeCommit { oid } } } }
 files(first:35) { totalCount pageInfo { hasNextPage } nodes { path } }
"""
SECURITY = re.compile(r'\b(?:security|vulnerab\w*|cve-\d{4}|GHSA-[a-z0-9]{4}-|advisory|advisories)\b|\bnpm\s+audit\b|dependabot alerts?', re.I)
DEP = re.compile(r'\b(?:bump(?:s|ing|ed)?|upgrad(?:e|es|ing)|dependencies|dependency|npm audit|overrides?|lockfile|dependabot|renovate)\b', re.I)
BOT = re.compile(r'dependabot|renovate|greenkeeper|snyk',re.I)
CSV_FIELDS = ('repo pr pr_url created_at title author branch first_sha first_parent first_committed_at first_message '
              'lock_paths files_complete security_signal dependency_signal').split()


def pack(directory, raw, receipt):
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as td:
        batch = Path(td) / 'page'
        batch.mkdir()
        (batch / 'response.gz').write_bytes(gzip.compress(raw, mtime=0))
        receipt['sha256'] = hashlib.sha256(raw).hexdigest()
        receipt['retrieved_at'] = utc_now()
        (batch / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        batch.rename(directory)


def get_page(repo, cursor, offline, index):
    path = OUT / 'pages' / repo / str(index)
    query = """query($owner:String!, $repo:String!, $after:String) {
      repository(owner:$owner, name:$repo) {
        nameWithOwner pullRequests(first:%d, after:$after, orderBy:{field:CREATED_AT, direction:DESC}) {
          pageInfo { hasNextPage endCursor } nodes { %s }
        }
      }
    }""" % (PAGE, NODE_FIELDS)
    request = dict(url='https://api.github.com/graphql', repo=repo, after=cursor,
                   query_sha256=hashlib.sha256(query.encode()).hexdigest())
    if not (path/'receipt.json').exists():
        if offline:
            raise FileNotFoundError(path)
        owner,name = repo.split('/')
        cmd = ['gh','api','graphql','-f','query='+query,'-f','owner='+owner,'-f','repo='+name]
        if cursor: cmd += ['-f','after='+cursor]
        for n in range(5):
            call = subprocess.run(cmd, capture_output=True)
            if call.returncode == 0:
                break
            if n == 4:
                raise RuntimeError(f'{repo} page {index}: {call.stderr.decode()[:380]}')
            time.sleep(3 * (n + 1))
        parsed = json.loads(call.stdout)
        if parsed.get('errors') or not parsed['data']['repository']:
            raise ValueError(f'Missing page in {repo}: {str(parsed.get("errors"))[:300]}')
        pack(path, call.stdout, request.copy())
    receipt = json.loads((path/'receipt.json').read_bytes())
    raw = gzip.decompress((path/'response.gz').read_bytes())
    if any(receipt.get(k)!=v for k,v in request.items()) or hashlib.sha256(raw).hexdigest()!=receipt['sha256']:
        raise ValueError(f'Mismatched page receipt {path}')
    return json.loads(raw)['data']['repository']


def project(repo, node):
    files_meta=node['files']
    files = [f['path'] for f in files_meta['nodes']] if files_meta else []
    commits=node['commits']['nodes']
    commit=commits[0]['commit'] if commits else {}
    parents=commit.get('parents',{}).get('nodes',[])
    title=node['title']
    first_message=commit.get('message','')
    body=node.get('body') or ''
    branch=node['headRefName']
    author=(node.get('author') or {}).get('login','')
    pushes = node['timelineItems']['nodes']
    original = (pushes[0].get('beforeCommit') or {}).get('oid','') if pushes else ''
    source={'title':title, 'branch':branch, 'commit':first_message, 'body':body}
    security='|'.join(k for k,v in source.items() if SECURITY.search(v))
    dep=[k for k,v in source.items() if DEP.search(v)]
    if BOT.search(author + ' ' + branch): dep.append('bot')
    if any(f.rsplit('/',1)[-1] in {'package.json','package-lock.json','npm-shrinkwrap.json'} for f in files):
        dep.append('npm-file')
    complete = bool(files_meta is not None and not files_meta['pageInfo']['hasNextPage'])
    return dict(repo=repo, pr=node['number'],pr_url=node['url'],created_at=node['createdAt'],
                title=title,body=body,author=author,branch=branch,first_sha=commit.get('oid',''),
                pre_force_sha=original,first_force_at=pushes[0].get('createdAt','') if pushes else '',
                first_parent=(parents[0]['oid'] if parents else ''),first_committed_at=commit.get('committedDate',''),
                first_message=first_message,files=files,files_complete=complete,
                lock_paths='|'.join(f for f in files if f.rsplit('/',1)[-1] in ('package-lock.json','npm-shrinkwrap.json')),
                security_signal=security,dependency_signal='|'.join(dep))


def enumerate_repo(repo, offline):
    count=0
    cursor=None
    cursors=set()
    oldest=None
    ids=set()
    rows=[]
    while True:
        count += 1
        page=get_page(repo,cursor,offline,count)
        if page['nameWithOwner'].lower()!=repo.lower():
            raise ValueError(f"Changed repository name: {repo} -> {page['nameWithOwner']}")
        prs = page['pullRequests']
        dates=[p['createdAt'] for p in prs['nodes']]
        if dates!=sorted(dates,reverse=True) or (dates and oldest and dates[0] > oldest):
            raise ValueError(f'PRs out of order for {repo}')
        for node in prs['nodes']:
            if START<=node['createdAt']<END:
                if node['number'] in ids: raise ValueError(f'Duplicate {repo}#{node["number"]}')
                ids.add(node['number'])
                rows.append(project(repo,node))
        oldest = dates[-1] if dates else None
        if oldest and oldest < START or not prs['pageInfo']['hasNextPage']: break
        cursor=prs['pageInfo']['endCursor']
        if not cursor or cursor in cursors: raise ValueError(f'Invalid cursor for {repo}')
        cursors.add(cursor)
    coverage=dict(repo=repo, pages=count, opened_in_window=len(rows), last_page_oldest=oldest or '',
                  stop='before_start' if oldest and oldest<START else 'exhausted')
    return rows,coverage


def outputs(results, protocol_hash):
    rows=sorted((r for group,_ in results for r in group),key=lambda r:(r['created_at'],r['repo'].lower(),r['pr']))
    coverage=sorted((v for _,v in results),key=lambda v:v['repo'].lower())
    OUT.mkdir(parents=True,exist_ok=True)
    payload=''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows).encode()
    (OUT/'prs.jsonl.gz').write_bytes(gzip.compress(payload,mtime=0))
    write_csv(OUT/'prs.csv',CSV_FIELDS,[{k:r[k] for k in CSV_FIELDS} for r in rows])
    write_csv(OUT/'coverage.csv',list(coverage[0]),coverage)
    receipt=dict(protocol_sha256=protocol_hash, start_inclusive=START,end_exclusive=END,
        row_count=len(rows),repositories=len(coverage),order=['created_at','casefold(repo)','pr'],
        row_sha256=hashlib.sha256(payload).hexdigest(),pages=sum(v['pages'] for v in coverage))
    (OUT/'inventory_receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f"{len(rows)} openings, {len(coverage)} repositories, {receipt['pages']} API pages",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline',action='store_true')
    args=parser.parse_args()
    protocol=PROTOCOL.read_bytes()
    configuration=json.loads(protocol)
    if (configuration['opened_from_inclusive'], configuration['opened_until_exclusive']) != (START,END):
        raise ValueError('Frozen time window differs from enumeration window')
    repos=configuration['repositories']
    if not repos or len({v.lower() for v in repos})!=len(repos):
        raise ValueError('Missing or duplicated repository in frozen frame')
    with ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(lambda r:enumerate_repo(r,args.offline),repos))
    outputs(results, hashlib.sha256(protocol).hexdigest())


if __name__=='__main__': main()
