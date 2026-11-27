"""Freeze bounded, outcome-blind GitHub search results before screening."""
import concurrent.futures
import datetime as dt
import gzip
import json
import re
import os
import time
from storage import HERE, PROTOCOL as P, WORK, Store, encoded, graphql, pack, sha

FIELDS = """issueCount nodes { ... on PullRequest {
 id number title createdAt headRefName author {login}
 repository {id nameWithOwner isFork isMirror visibility owner{id login}}
}}"""
def named_in_title(title, package):
    return bool(re.search(r'\bbump\s+' + re.escape(package) + r'(?=\s|$|,)', title, re.I))

def strata():
    start = dt.date.fromisoformat(P['frame_start_utc'])
    end = dt.date.fromisoformat(P['frame_end_inclusive_utc'])
    while start <= end:
        high = min(start + dt.timedelta(days=P['days_per_stratum']-1), end)
        for p in P['packages']:
            yield p, f'is:pr author:app/dependabot "automated security fix PRs" "{p}" in:title,body created:{start}..{high} sort:created-asc'
        start = high + dt.timedelta(days=1)

def run():
    store = Store()
    protocol_bytes=(HERE/'protocol.json').read_bytes()
    store.put('protocol-v1.json', protocol_bytes)
    if os.environ.get('QP_FRAME_WAIT')=='1' and 'frame-v1.json.gz' not in store.names:
        # The initial metadata-only selection can be prepared by a separate authenticated collector.
        for _ in range(30):
            time.sleep(15)
            store=Store()
            if 'frame-v1.json.gz' in store.names:break
    if 'frame-v1.json.gz' in store.names:
        frame=json.loads(gzip.decompress(store.read('frame-v1.json.gz')))
        assert frame['protocol_sha256']==sha(protocol_bytes)
        print('Frozen frame available.',len(frame['ordered_candidates']), flush=True)
        return
    candidates={}; receipts=[]
    tasks=list(strata())
    def fetch(task):
        pkg,query=task
        path=WORK/('search-'+sha(query.encode())+'.json.gz')
        if path.exists():
            return json.loads(gzip.decompress(path.read_bytes()))
        reply=graphql('query($q:String!){s:search(query:$q,type:ISSUE,first:'+str(P['search_page_size'])+'){'+FIELDS+'}}',{'q':query})['s']
        result={'page':reply,'observed_utc':dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}
        tmp=path.with_suffix('.part')
        tmp.write_bytes(pack(result));tmp.replace(path)
        return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for (pkg,query),result in zip(tasks,pool.map(fetch,tasks)):
            page=result['page'];ids=[];kept=[]
            for pr in page['nodes']:
                if not pr or not pr.get('id'):
                    continue
                ids.append(pr['id'])
                repo=pr['repository'];owner=repo['owner'];author=(pr['author'] or {}).get('login')
                if (author!='dependabot' or repo['visibility']!='PUBLIC' or repo['isFork'] or repo['isMirror']
                        or owner['login'].lower() in P['excluded_pilot_owners'] or not named_in_title(pr['title'],pkg)
                        or not pr['headRefName'].startswith('dependabot/npm_and_yarn/')):
                    continue
                kept.append(pr['id'])
                row=candidates.setdefault(pr['id'], dict(id=pr['id'],repo_id=repo['id'],repo=repo['nameWithOwner'],
                    owner_id=owner['id'],number=pr['number'],opened=pr['createdAt'],package=pkg,strata=[]))
                row['strata'].append(len(receipts))
            receipts.append(dict(package=pkg,query=query,reported_hits=page['issueCount'],returned_ids=ids,passed_metadata=kept,
                                 observed_utc=result['observed_utc']))
            if len(receipts)%10==0: print(f'{len(receipts)}/{len(tasks)} strata; {len(candidates)} candidate PRs',flush=True)
    ranked=sorted(candidates.values(),key=lambda r:(sha((P['seed']+'|'+r['id']).encode()),r['id']))
    for n,row in enumerate(ranked,1):row['rank']=n
    frame=dict(protocol_sha256=sha(protocol_bytes),frozen_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),strata=receipts,ordered_candidates=ranked)
    store.put('frame-v1.json.gz',pack(frame))
    print('Frozen',len(ranked),'candidate PRs in',len({v['owner_id'] for v in ranked}),'owners')
if __name__=='__main__':
    run()
