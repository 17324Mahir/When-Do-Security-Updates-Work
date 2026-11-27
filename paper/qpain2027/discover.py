"""Freeze bounded, outcome-blind GitHub search results before screening."""
import datetime as dt
import gzip
import json
import re
import time
from storage import HERE, PROTOCOL as P, Store, encoded, graphql, pack, sha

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
    if 'frame-v1.json.gz' in store.names:
        frame=json.loads(gzip.decompress(store.read('frame-v1.json.gz')))
        assert frame['protocol_sha256']==sha(protocol_bytes)
        print('Frozen frame available.',len(frame['ordered_candidates']), flush=True)
        return
    candidates={}; receipts=[]
    tasks=list(strata())
    for start in range(0,len(tasks),3):
        batch=tasks[start:start+3]
        fields=' '.join(f's{i}:search(query:$q{i}, type:ISSUE, first:{P["search_page_size"]}) {{ {FIELDS} }}' for i in range(len(batch)))
        args=','.join(f'$q{i}:String!' for i in range(len(batch)))
        records=graphql('query('+args+'){'+fields+'}',{f'q{i}':q for i,(_,q) in enumerate(batch)})
        for i,(pkg,query) in enumerate(batch):
            page=records['s'+str(i)];ids=[];kept=[]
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
                                 observed_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')))
        print(f'{start+len(batch)}/{len(tasks)} strata; {len(candidates)} candidate PRs',flush=True)
        time.sleep(1.5)
    ranked=sorted(candidates.values(),key=lambda r:(sha((P['seed']+'|'+r['id']).encode()),r['id']))
    for n,row in enumerate(ranked,1):row['rank']=n
    frame=dict(protocol_sha256=sha(protocol_bytes),frozen_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),strata=receipts,ordered_candidates=ranked)
    store.put('frame-v1.json.gz',pack(frame))
    print('Frozen',len(ranked),'candidate PRs in',len({v['owner_id'] for v in ranked}),'owners')
if __name__=='__main__':
    run()
