"""Screen in frozen rank order. Process lockfiles on the runner and archive evidence in the release."""
import concurrent.futures
import csv
import datetime as dt
import gzip
import io
import json
import re
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from discover import named_in_title
from storage import HERE, PROTOCOL as P, REPOSITORY, TAG, Store, encoded, graphql, pack, sha

ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from recent_panel import affected_version
from reconstruct_graph import REGISTRIES, normalize_packages, package_name, reconstruct, registry_version
from collect_repositories import TLS

COMMIT = 'oid committedDate tree{oid} messageHeadline parents(first:2){totalCount nodes{oid tree{oid}}}'
DETAILS = """query($ids:[ID!]!){nodes(ids:$ids){ ... on PullRequest {
 id number title body createdAt lastEditedAt headRefOid headRefName author{login}
 repository{nameWithOwner id visibility isFork isMirror owner{id}}
 files(first:40){totalCount nodes{path changeType}}
 commits(first:5){totalCount nodes{commit{COMMIT}}}
 timelineItems(first:1,itemTypes:[HEAD_REF_FORCE_PUSHED_EVENT]){totalCount nodes{
 ... on HeadRefForcePushedEvent{createdAt beforeCommit{COMMIT}} }}
}}}""".replace('COMMIT', COMMIT)
SAFE_NAME = re.compile(r'^[\w.@/-]+$', re.ASCII)
SHA1 = re.compile(r'[0-9a-f]{40}')
MAX_BYTES = 24*1024*1024
def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')

class Decision(Exception):
    def __init__(self, kind, reason):
        self.kind, self.reason = kind, reason

def reject(reason):
    raise Decision('excluded',reason)
def uncertain(reason):
    raise Decision('unresolved',reason)

def raw(repo, rev, path):
    if not re.fullmatch(r'[\w.-]+/[\w.-]+',repo,re.ASCII) or not SHA1.fullmatch(rev) or not valid_path(path):
        uncertain('invalid_source_path')
    url=f'https://raw.githubusercontent.com/{repo}/{rev}/{quote(path)}'
    for attempt in range(4):
        try:
            with urlopen(Request(url,headers={'User-Agent':'network-cohort-research'}),timeout=35,context=TLS) as response:
                b=response.read(MAX_BYTES+1)
            if len(b)>MAX_BYTES: uncertain('source_exceeds_size_bound')
            try:
                v=json.loads(b)
            except (ValueError,UnicodeDecodeError):
                uncertain('invalid_source_json')
            if not isinstance(v,dict):uncertain('invalid_source_json')
            return v,{'url':url,'sha256':sha(b),'bytes':len(b),'retrieved':now(),'http':200}
        except HTTPError as e:
            if e.code in (404,410):return None,{'url':url,'http':e.code,'retrieved':now()}
            if e.code in (401,403,451):uncertain('source_inaccessible')
            if e.code not in (429,500,502,503,504):raise
            delay=e.headers.get('Retry-After','')
        except (URLError,TimeoutError,ConnectionError):
            delay=''
        if attempt==3:raise RuntimeError('Transient source error; resume the batch')
        time.sleep(min(50,int(delay) if delay.isdigit() else 3*(attempt+1)))
def valid_path(path):
    return bool(path and len(path)<=500 and not path.startswith('/') and not any(p in ('','.','..') for p in path.split('/')) and not any(ord(c)<32 or c in '?#\\' for c in path))

def opening(pr, pkg):
    events=pr['timelineItems']
    if events['nodes']:
        event=events['nodes'][0]
        c=event and event.get('beforeCommit')
        if not c or c['committedDate']>pr['createdAt'] or not named_in_title(c['messageHeadline'],pkg):
            uncertain('opening_rewrite_unresolved')
        first=last=c;method='first force-push previous commit, pre-opening date and package-specific commit subject'
    else:
        commits=[n['commit'] for n in pr['commits']['nodes']]
        at_open=[c for c in commits if c['committedDate']<=pr['createdAt']]
        if (not at_open or at_open!=commits[:len(at_open)] or
            (len(at_open)==len(commits) and len(commits)<pr['commits']['totalCount'])):
            uncertain('opening_stack_unresolved')
        first,last=at_open[0],at_open[-1]
        if not any(named_in_title(c['messageHeadline'],pkg) for c in at_open):uncertain('opening_target_unresolved')
        method='listed opening commits before PR creation'
    if first['parents']['totalCount']!=1 or last['parents']['totalCount']!=1:uncertain('ambiguous_opening_parent')
    parent=first['parents']['nodes'][0]
    return {'parent':parent['oid'],'candidate':last['oid'],'parent_tree':parent['tree']['oid'],'candidate_tree':last['tree']['oid'],
            'committed_at':last['committedDate'],'method':method}
def location(pr, ident):
    files=pr['files']; names=[n['path'] for n in files['nodes']]
    if len(names)!=files['totalCount']:uncertain('file_list_truncated')
    locks=[n for n in names if PurePosixPath(n).name in ('npm-shrinkwrap.json','package-lock.json')]
    manifests=[n for n in names if PurePosixPath(n).name=='package.json']
    if len(locks)>1:uncertain('multiple_component_locks')
    if locks:lp=locks[0]
    elif len(manifests)==1:lp=str(PurePosixPath(manifests[0]).with_name('package-lock.json'))
    elif len(manifests)>1:uncertain('multiple_component_manifests')
    elif pr['headRefOid']==ident['candidate']:reject('no_changed_npm_input')
    else:uncertain('opening_component_unresolved')
    if not valid_path(lp):uncertain('invalid_component_path')
    return lp,str(PurePosixPath(lp).with_name('package.json')),pr['headRefOid']==ident['candidate'],lp in names

def evidence_copy(v, lock=False):
    """Archive graph structure, versions and dependency declarations without URLs or source scripts."""
    def project(e):
        if not isinstance(e,dict):return {}
        d={k:e[k] for k in ('name','version','dev','optional','devOptional','inBundle','link','bundleDependencies','bundledDependencies','workspaces') if k in e}
        if e.get('link') and isinstance(e.get('resolved'),str) and valid_path(e['resolved']):d['resolved']=e['resolved']
        resolved=e.get('resolved')
        if isinstance(resolved,str) and resolved.startswith(('https://','http://')):
            host=urlsplit(resolved).hostname
            d['registry_host']=host if host in REGISTRIES else '[other host]'
        for key in ('dependencies','devDependencies','peerDependencies','optionalDependencies'):
            deps=e.get(key,{})
            if isinstance(deps,dict) and deps:
                d[key]={n:(s if isinstance(s,str) and len(s)<=160 and re.fullmatch(r'[\w .~^<>=*|+-]+',s) else '[nonstandard spec]') for n,s in deps.items()}
        if e.get('peerDependenciesMeta'):
            d['peerDependenciesMeta']={n:{'optional':True} for n,props in e['peerDependenciesMeta'].items() if isinstance(props,dict) and props.get('optional')}
        return d
    if lock:return dict(lockfileVersion=v.get('lockfileVersion'),packages={loc:project(e) for loc,e in v.get('packages',{}).items()})
    return dict(manifest=project(v),script_names=sorted(v.get('scripts',{})))
def verdict(copies):
    if any(v is True for v in copies):return 'residual'
    if any(v is None for v in copies):return 'unresolved'
    return 'cleared'

def inspect(row,pr,index):
    if not pr:uncertain('record_inaccessible')
    repo=pr['repository'];pkg=row['package']
    if repo['id']!=row['repo_id'] or repo['owner']['id']!=row['owner_id']:uncertain('identity_changed')
    if repo['isFork'] or repo['isMirror'] or repo['visibility']!='PUBLIC':reject('fork_mirror_or_nonpublic')
    if (pr['author'] or {}).get('login')!='dependabot' or not named_in_title(pr['title'],pkg) or not pr['headRefName'].startswith('dependabot/npm_and_yarn/'):uncertain('proposal_identity_changed')
    body=pr.get('body') or ''
    marker=re.search(r'you can disable automated security fix PRs for this repo from the\s*\[security alerts page\]',body,re.I)
    if not marker:uncertain('security_footer_unconfirmed')
    if pr['lastEditedAt'] and pr['lastEditedAt']>pr['createdAt']:uncertain('opening_security_text_edited')
    ident=opening(pr,pkg)
    lp,mp,exact_diff,changed_lock=location(pr,ident)
    name=repo['nameWithOwner']
    L,lr=raw(name,ident['parent'],lp)
    if L is None:
        if not changed_lock and exact_diff:
            alt=str(PurePosixPath(lp).with_name('npm-shrinkwrap.json'))
            L,lr=raw(name,ident['parent'],alt)
            if L is not None:lp=alt
        if L is None:uncertain('parent_npm_lock_unavailable')
    if L.get('lockfileVersion') not in (2,3) or not isinstance(L.get('packages'),dict):uncertain('unsupported_lock_schema')
    M,mr=raw(name,ident['parent'],mp)
    if M is None:uncertain('parent_manifest_unavailable')
    if not isinstance(L['packages'].get(''),dict) or any(not isinstance(e,dict) for e in L['packages'].values()):uncertain('missing_root_lock_entry')
    roots = [M, L['packages']['']]
    direct=any(pkg in x.get(k,{}) for x in roots for k in ('dependencies','devDependencies','optionalDependencies','peerDependencies'))
    if direct:reject('named_package_declared_directly')
    entries=normalize_packages(L,M)
    installs=[(path,v) for path,v in entries.items() if path and isinstance(v,dict) and package_name(path,v)==pkg]
    if not installs:reject('named_package_absent_from_parent_lock')
    records=[v for v in index.get(pkg,[]) if v['published']<=ident['committed_at'] and (not v['withdrawn'] or v['withdrawn']>ident['committed_at'])]
    def affected(a,v):
        try:return affected_version(a,v.get('version',''))[0]
        except (ValueError,TypeError):return None
    preliminary=[a for a in records if any(affected(a,v) is True for _,v in installs)]
    if not preliminary:
        if any(affected(a,v) is None for a in records for _,v in installs):uncertain('unresolved_parent_version')
        reject('no_known_affected_parent_version')
    edges,_,_=reconstruct(M,L,{'repo_id':name,'snapshot_id':ident['parent'],'commit_sha':ident['parent']})
    matched={e['child_location']:json.loads(e['dependency_path']) for e in edges if e['package_name']==pkg and e['is_direct']=='false' and e['registry_eligible']=='true'}
    # npm omits a registry URL for bundled entries; a concrete bundled path and version remain required.
    for e in edges:
        if e['package_name']==pkg and e['is_direct']=='false' and entries[e['child_location']].get('inBundle'):
            matched[e['child_location']]=json.loads(e['dependency_path'])
    targets=[a for a in preliminary if any(s in matched and affected(a,v) is True for s,v in installs)]
    if not targets:uncertain('indirect_path_or_package_identity_unresolved')
    def after(path):
        try:
            return raw(name,ident['candidate'],path)
        except Decision as exc:
            return None,{'url':f'https://raw.githubusercontent.com/{name}/{ident["candidate"]}/{quote(path)}','http':None,'reason':exc.reason,'retrieved':now()}
    C,cr=after(lp)
    N,nr=after(mp)
    if not exact_diff and (C is None or L==C) and (N is None or M==N):
        uncertain('opening_npm_change_unproven')
    if exact_diff and C==L and N==M:uncertain('opening_npm_change_unproven')
    inspectable=C is not None and C.get('lockfileVersion') in (2,3) and isinstance(C.get('packages'),dict) and isinstance(C['packages'].get(''),dict) and all(isinstance(e,dict) for e in C['packages'].values())
    candidate=[(s,v) for s,v in C['packages'].items() if s and isinstance(v,dict) and package_name(s,v)==pkg] if inspectable else []
    results=[]
    for a in targets:
        pre=[dict(path=s,version=v.get('version'),affected=affected(a,v),chain=matched.get(s)) for s,v in installs]
        post=[dict(path=s,version=v.get('version'),affected=affected(a,v) if registry_version(v) or v.get('inBundle') else None) for s,v in candidate]
        results.append(dict(advisory=a['id'],published=a['published'],range_blob=a['blob'],ranges=a['entries'],
                            parent_copies=pre,candidate_copies=post,clearance=verdict([x['affected'] for x in post]) if inspectable else 'unresolved'))
    clear=verdict([True if a['clearance']=='residual' else None if a['clearance']=='unresolved' else False for a in results])
    case=dict(rank=row['rank'],id=row['id'],repo=name,repo_id=row['repo_id'],owner_id=row['owner_id'],pr=row['number'],
              url=f'https://github.com/{name}/pull/{row["number"]}',opened=row['opened'],package=pkg,
              lockfile=lp,component=str(PurePosixPath(lp).parent),identity=ident,body_sha256=sha(body.encode()),
              security_marker=marker.group(),body_last_edited=pr['lastEditedAt'],targets=results,clearance=clear,
              integration='unassessed',sources={'parent_lock':lr,'candidate_lock':cr,'parent_manifest':mr,'candidate_manifest':nr},
              lock_transition=sha(encoded([lr.get('sha256'),cr.get('sha256') or cr['http']])),
              tree_transition=ident['parent_tree']+'/'+ident['candidate_tree'])
    docs={'parent_lock':evidence_copy(L,True),'parent_manifest':evidence_copy(M)}
    if inspectable:docs['candidate_lock']=evidence_copy(C,True)
    if N is not None:docs['candidate_manifest']=evidence_copy(N)
    return case,docs

def screen_one(row,pr,index):
    try:
        data,docs=inspect(row,pr,index)
        return ('eligible','source_confirmed',data,docs)
    except Decision as exc:
        return (exc.kind,exc.reason,None,None)

def overview(store,state):
    cs=state['cases']; counts=Counter(r[1] for r in state['screening'])
    status={'target':P['target_cases'],'frame_candidates':state['frame_size'],'screened_ranks':len(state['screening']),'eligible_owner_separated_cases':len(cs),
            'distinct_repositories':len({r['repo_id'] for r in cs}),'distinct_owners':len({r['owner_id'] for r in cs}),
            'clearance':dict(Counter(r['clearance'] for r in cs)),'integration_manually_verified':0,
            'screening_dispositions':dict(counts),'screening_reasons':dict(Counter(r[2] for r in state['screening'])),
            'frozen_frame_sha256':state['frame_sha256'],'updated_utc':now()}
    buf=io.StringIO(newline='')
    w=csv.writer(buf);w.writerow(['case','frame_rank','repository','repository_id','owner_id','pr','pr_url','opened_utc','named_package','component','parent_sha','candidate_sha','matched_advisories','scoped_clearance','integration','evidence_asset'])
    for i,r in enumerate(cs,1):
        w.writerow([i,r['rank'],r['repo'],r['repo_id'],r['owner_id'],r['pr'],r['url'],r['opened'],r['package'],r['component'],r['identity']['parent'],r['identity']['candidate'],','.join(a['advisory'] for a in r['targets']),r['clearance'],r['integration'],r['asset']])
    store.put('cases.csv',buf.getvalue().encode(),True)
    store.put('status.json',json.dumps(status,indent=2).encode(),True)
    md=f"""# Network dependency security updates

As of {status['updated_utc']}, **{len(cs)} of {P['target_cases']} eligible owner-separated cases** have been enrolled after screening {len(state['screening'])} ranked entries from {state['frame_size']} candidate PRs.

The case table contains one historical security proposal per GitHub owner and repository. Membership requires a confirmed affected transitive installation in the parent. Lockfile clearance is reported against the published ranges for the PR's named package within the recorded component. CI integration requires a separate evidence review.

Download **cases.csv** for a spreadsheet-ready index, **status.json** for counts, and **protocol-v1.json** and **frame-v1.json.gz** for selection. Each case lists a compressed evidence asset with before/after graph extracts. The latest numbered checkpoint contains citations, version ranges, screening reasons and case records. The pilot has a separate denominator.
"""
    store.put('STATUS.md',md.encode(),True)
    print(json.dumps(status),flush=True)

def run():
    store=Store(); framebytes=store.read('frame-v1.json.gz');frame=json.loads(gzip.decompress(framebytes));candidates=frame['ordered_candidates']
    assert frame['protocol_sha256']==sha((HERE/'protocol.json').read_bytes())
    a=(ROOT/'data/followup/eligibility/advisories.json.gz').read_bytes()
    assert sha(a)==P['advisory_index_sha256']
    advisory_index=json.loads(gzip.decompress(a));assert advisory_index['commit']==P['advisory_edition_commit']
    state={'frame_sha256':sha(framebytes),'frame_size':len(candidates),'screening':[],'cases':[],'assets':[]}
    prior=sorted(k for k in store.names if re.fullmatch(r'checkpoint-\d{6}\.json\.gz',k))
    if prior:
        state=json.loads(gzip.decompress(store.read(prior[-1])));assert state['frame_sha256']==sha(framebytes)
    owners=set();repos=set();trees=set();locks=set()
    def keys(c):return [c['owner_id'],c['repo_id'],c['tree_transition'],c['lock_transition']]
    pools=[owners,repos,trees,locks]
    for c in state['cases']:
        for pool,val in zip(pools,keys(c)):
            assert val not in pool;pool.add(val)
    start=len(state['screening']);target=P['target_cases'];batch_size=96
    if len(owners)==target or start==len(candidates):
        overview(store,state);return
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as workers:
        while start<len(candidates) and len(owners)<target:
            segment=candidates[start:start+batch_size];blobs={};added=[]
            for sub in range(0,len(segment),16):
                chunk=segment[sub:sub+16]
                needed=[v for v in chunk if v['owner_id'] not in owners and v['repo_id'] not in repos]
                items={}
                if needed:
                    response=graphql(DETAILS,{'ids':[v['id'] for v in needed]})['nodes']
                    if len(response)!=len(needed):raise RuntimeError('Incomplete node array')
                    for q,node in zip(needed,response):
                        if node is not None and node['id']!=q['id']:raise RuntimeError('Mismatched proposal identity')
                        items[q['id']]=workers.submit(screen_one,q,node,advisory_index['packages'])
                for q in chunk:
                    kind,reason='duplicate','owner_or_repository_already_enrolled'
                    if q['owner_id'] not in owners and q['repo_id'] not in repos:
                        kind,reason,c,docs=items[q['id']].result()
                        if c:
                            if c['lock_transition'] in locks or c['tree_transition'] in trees:
                                kind,reason='duplicate','identical_tree_or_lockfile_transaction'
                            else:
                                for pool,val in zip(pools,keys(c)):pool.add(val)
                                c['archives']={}
                                for name,doc in docs.items():
                                    b=encoded(doc);fp=sha(b);blobs[fp]=b;c['archives'][name]=fp
                                state['cases'].append(c);added.append(c)
                    state['screening'].append([q['rank'],kind,reason])
                    if len(owners)==target:break
                if len(owners)==target:break
            end=len(state['screening'])
            if added:
                packbuf=io.BytesIO()
                with zipfile.ZipFile(packbuf,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
                    for digest,b in sorted(blobs.items()):
                        info=zipfile.ZipInfo('graphs/'+digest+'.json',(2026,11,28,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
                        z.writestr(info,b,compresslevel=5)
                data=packbuf.getvalue();asset=f'evidence-{start+1:06}-{end:06}-{sha(data)[:12]}.zip'
                store.put(asset,data)
                state['assets'].append(dict(name=asset,sha256=sha(data),cases=len(added),bytes=len(data)))
                for c in added:c['asset']=asset
            store.put(f'checkpoint-{end:06}.json.gz',pack(state))
            print(f'Screened {end}; eligible {len(owners)}; durable checkpoint saved.',flush=True)
            if start==0 or len(state['assets'])%4==0 or len(owners)==target or end==len(candidates):overview(store,state)
            start=end
if __name__=='__main__':
    run()
