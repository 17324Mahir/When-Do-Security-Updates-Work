"""Resolve transitive npm security intent and lock paths without reading project CI outcomes."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import lru_cache
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import threading
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import urlopen, Request

from collect_repositories import ROOT, TLS
from recent_panel import affected_version, EDITIONS, git_id, git_tree_id
from reconstruct_graph import reconstruct, normalize_packages, package_name

OUT = ROOT / 'data/followup/eligibility'
LOCKS = defaultdict(threading.Lock)


def write(path, body):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        stream.write(body)
    os.replace(stream.name,path)


def packed(data):
    return json.dumps(data,separators=(',',':'),sort_keys=True).encode()


def build_index(archive):
    edition=EDITIONS['recent']
    prefix=f"advisory-database-{edition['commit']}/advisories/github-reviewed/"
    tree, packages=[],defaultdict(list)
    with tarfile.open(archive,'r|gz') as tar:
        for m in tar:
            if not m.name.startswith(prefix):
                if tree:break
                continue
            if not m.isfile():continue
            b=tar.extractfile(m).read()
            tree.append((m.name[len(prefix):],b'100755' if m.mode & 0o111 else b'100644',git_id('blob',b)))
            if not m.name.endswith('.json'): continue
            d=json.loads(b)
            scoped=defaultdict(list)
            for rec in d.get('affected',[]):
                if rec['package']['ecosystem']!='npm': continue
                item={k:rec[k] for k in ('ranges','versions') if k in rec}
                hint=rec.get('database_specific',{}).get('last_known_affected_version_range')
                if hint: item['last_known_affected_version_range']=hint
                scoped[rec['package']['name']].append(item)
            for pkg,entries in scoped.items():
                packages[pkg].append(dict(id=d['id'],published=d['published'],withdrawn=d.get('withdrawn'),entries=entries,
                                          blob=git_id('blob',b).hex()))
    if git_tree_id(tree)!=edition['reviewed_tree']:raise ValueError('Reviewed tree identity mismatch')
    index=dict(commit=edition['commit'],reviewed_tree=edition['reviewed_tree'],packages=packages)
    write(OUT/'advisories.json.gz',gzip.compress(packed(index),mtime=0))
    print(len(packages),'npm package names in pinned reviewed advisory source')


@lru_cache(maxsize=1)
def advisories():
    d=json.loads(gzip.decompress((OUT/'advisories.json.gz').read_bytes()))
    assert d['reviewed_tree']==EDITIONS['recent']['reviewed_tree']
    return d['packages']


def source(path,url,fetch,offline):
    dest=OUT/'sources'/path
    with LOCKS[str(dest)]:
        if not dest.exists():
            if offline:raise FileNotFoundError(dest)
            raw=fetch()
            rec=dict(url=url,sha256=hashlib.sha256(raw).hexdigest(),data=json.loads(raw))
            write(dest,gzip.compress(packed(rec),mtime=0))
        rec=json.loads(gzip.decompress(dest.read_bytes()))
    if rec['url']!=url or hashlib.sha256(packed(rec['data'])).hexdigest()!=rec['sha256']:
        raise ValueError(f'Invalid source: {dest}')
    return rec['data']


def api(route,offline,project=lambda data:data):
    key=hashlib.sha256(route.encode()).hexdigest()
    def fetch():
        data=subprocess.check_output(['gh','api','--allow-escape-sequences',route],timeout=85)
        return packed(project(json.loads(data)))
    return source('api/'+key+'.json.gz','https://api.github.com/'+route,fetch,offline)


def lockdata(repo,sha,path,offline):
    url=f'https://raw.githubusercontent.com/{repo}/{sha}/{quote(path)}'
    def fetch():
        try:
            with urlopen(Request(url,headers={'User-Agent':'research-pilot'}),timeout=40,context=TLS) as r:
                data=r.read()
            return packed(dict(status=200,file=json.loads(data)))
        except HTTPError as ex:
            if ex.code!=404:raise
            return packed(dict(status=404))
    return source(f'files/{repo}/{sha}/{path}.gz',url,fetch,offline)


def bot_job(job,repo,offline):
    route=f"repos/{repo}/actions/jobs/{job['id']}/logs"
    def fetch():
        log=subprocess.check_output(['gh','api','--allow-escape-sequences',route],timeout=65).decode('utf-8-sig')
        raw=next((l.split('Job definition: ',1)[1] for l in log.splitlines() if 'Job definition: ' in l),None)
        if not raw:return packed(dict(job=job['id'],no_definition=True))
        d=json.loads(raw)['job']
        keep={k:d.get(k) for k in ('package-manager','security-updates-only','source','dependencies','security-advisories','updating-a-pull-request')}
        keep['created']=[l.split('Z ',1)[-1] for l in log.splitlines() if re.search(r'\|\s*created\s*\||Submitting [^|]+ pull request for creation',l,re.I)]
        keep['job']=job['id']
        keep['full_sha256']=hashlib.sha256(log.encode()).hexdigest()
        return packed(keep)
    return source(f'updaters/{repo}/{job["id"]}.json.gz','https://api.github.com/'+route,fetch,offline)


def datetime_utc(date):
    return datetime.fromisoformat(date.replace('Z','+00:00'))


def updater_jobs(row,offline):
    repo=row['repo']
    opened=datetime_utc(row['created_at'])
    intervals={opened.date(),(opened-timedelta(hours=2)).date()}
    matches=[]
    for day in sorted(intervals):
        for page in range(1,101):
            route=f'repos/{repo}/actions/runs?event=dynamic&created={day}&per_page=100&page={page}'
            def filter_runs(doc):
                return dict(count=doc['total_count'],runs=[{k:v[k] for k in ('name','id','created_at','run_started_at','updated_at')}
                    for v in doc['workflow_runs'] if v['name'].lower().startswith('npm_and_yarn')])
            data=api(route,offline,filter_runs)
            for run in data['runs']:
                started=datetime_utc(run['run_started_at'] or run['created_at'])
                if not started-timedelta(seconds=20)<=opened<=datetime_utc(run['updated_at'])+timedelta(seconds=40): continue
                rs=f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100"
                jobs=api(rs,offline,lambda d:[{k:j[k] for k in ('id','started_at','completed_at','html_url')} for j in d['jobs'] if j['name']=='Dependabot'])
                for job in jobs:
                    if not job['started_at'] or not job['completed_at']:continue
                    if not datetime_utc(job['started_at'])-timedelta(seconds=5)<=opened<=datetime_utc(job['completed_at'])+timedelta(seconds=15):continue
                    meta=bot_job(job,repo,offline)
                    matches.append(dict(run=run['id'],name=run['name'],url=job['html_url'],definition=meta))
            if page*100>=data['count']:break
    return matches


def lock_paths(row):
    value=row.get('lock_paths') or row.get('lockfile') or ''
    return value if isinstance(value,list) else value.split('|') if value else []


def range_matches(name,version,opened):
    hits=[]
    for rec in advisories().get(name,[]):
        if rec['published']>opened or rec['withdrawn'] and rec['withdrawn']<=opened: continue
        try: is_affected=affected_version(rec,version)[0]
        except ValueError: continue
        if is_affected:hits.append(rec['id'])
    return sorted(hits)


def compare(row,path,offline):
    repo=row['repo'];base=row['base_sha'];head=row['candidate_sha']
    manifest=str(PurePosixPath(path).parent/'package.json')
    docs=[]
    for sha in (base,head):
        packages=lockdata(repo,sha,path,offline)
        if packages['status']==404:
            docs.append(None);continue
        m=lockdata(repo,sha,manifest,offline)
        if m['status']!=200:
            return dict(path=path,reason='manifest missing')
        docs.append((m['file'],packages['file']))
    if not docs[0]:return dict(path=path,reason='no baseline npm lockfile')
    m,b=docs[0]
    graph,gaps,summary=reconstruct(m,b,dict(repo_id=repo,commit_sha=base,snapshot_id=base))
    old=normalize_packages(b,m)
    new=normalize_packages(docs[1][1],docs[1][0]) if docs[1] else {}
    changed={package_name(k,old[k]) for k in old if k and
                (k not in new or new[k].get('version')!=old[k].get('version'))}
    changed.update(package_name(k,new[k]) for k in new if k and
                (k not in old or new[k].get('version')!=old[k].get('version')))
    explicit=set(row.get('targets',[]))
    old_locations=defaultdict(dict)
    summaries=defaultdict(list)
    for e in graph:
        pkg=e['package_name'];ver=e['installed_version'];slot=e['child_location']
        if pkg not in changed and pkg not in explicit or slot in old_locations[pkg]:continue
        old_locations[pkg][slot]=ver
        bundled=bool(old[slot].get('inBundle') and not old[slot].get('link'))
        if e['is_direct']!='false' or (e['registry_eligible']!='true' and not bundled): continue
        gh=range_matches(pkg,ver,row['created_at'])
        if gh:
            summaries[pkg].append(dict(version=ver,slot=slot,path=json.loads(e['dependency_path']),registry=e['registry_eligible']=='true',bundled=bundled,advisories=gh))
    result={}
    for name,items in summaries.items():
        slots={k:rec.get('version','') for k,rec in new.items() if k and package_name(k,rec)==name}
        if not slots and not docs[1]:
            slots=None
        result[name]=dict(before=items,after=slots)
    return dict(path=path,graph_status=summary['status'],targets=result,baseline_lock_version=b['lockfileVersion'],
                changed=sorted(changed),baseline_direct={e['package_name']:e['installed_version'] for e in graph if e['is_direct']=='true' and e['package_name'] in explicit})


def update_report(row,offline):
    row=dict(row)
    row['created_at']=row.get('created_at') or row['opened_at']
    row['candidate_sha']=row.get('candidate_sha') or row.get('first_sha') or ''
    row['base_sha']=row.get('base_sha') or row.get('first_parent') or ''
    if row.get('package'):row['targets']=[row['package']]
    if row.get('pre_force_sha') and not row.get('opening_sha') and row.get('author')=='dependabot' and not row.get('explicit_revision'):
        sha=row['pre_force_sha']
        seen=[]
        for _ in range(12):
            route=f"repos/{row['repo']}/commits/{sha}?per_page=100"
            initial=api(route,offline,lambda d:dict(sha=d['sha'],parents=[p['sha'] for p in d['parents']],message=d['commit']['message'],files=[f['filename'] for f in d['files']]))
            if len(initial['parents'])!=1:raise ValueError('Ambiguous initial bot candidate parents')
            seen.append(sha)
            initial_files=[p for p in initial['files'] if PurePosixPath(p).name in ('package-lock.json','npm-shrinkwrap.json')]
            if initial_files or not re.search(r'(?:update|rebuild|build|compile|generate)\s+(?:the\s+)?(?:dist|bundle|artifacts)',initial['message'],re.I):
                break
            sha=initial['parents'][0]
        row.update(candidate_sha=sha,base_sha=initial['parents'][0],lock_paths=initial_files,pre_force_lineage=seen)
    title=row.get('title','')
    matches=[]
    if str(row.get('author','')).lower() in ('dependabot','dependabot[bot]','app/dependabot'):
        matches=updater_jobs(row,offline)
    for match in matches:
        meta=match['definition']
        if meta.get('security-updates-only') is True and meta.get('created'):
            row.setdefault('targets',[]).extend(e['dependency-name'] for e in meta.get('security-advisories',[]))
    paths=lock_paths(row)
    evidence=[compare(row,p,offline) for p in paths] if row['base_sha'] and row['candidate_sha'] else []
    return dict(repo=row['repo'],pr=row['pr'],created_at=row['created_at'],title=title,base_sha=row['base_sha'],candidate_sha=row['candidate_sha'],
                lockfiles=evidence,pre_force_lineage=row.get('pre_force_lineage',[]),bot_jobs=matches,nominated_targets=sorted(set(row.get('targets',[]))),intent=row.get('intent',''))


def run_one(row,offline):
    dest=OUT/'reviews'/row['repo'].replace('/','--')/(str(row['pr'])+'.json')
    try:
        result=update_report(row,offline)
        write(dest,(json.dumps(result,indent=2)+'\n').encode())
        return (row['repo'],row['pr'],'reviewed')
    except Exception as ex:
        return (row['repo'],row['pr'],str(ex))


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--build-index',type=Path)
    cli.add_argument('--input',type=Path)
    cli.add_argument('--collect',action='store_true')
    cli.add_argument('--workers',type=int,default=5)
    args=cli.parse_args()
    if args.build_index:build_index(args.build_index);return
    if not args.input:cli.error('--input or --build-index required')
    rows=[json.loads(l) for l in args.input.read_text().splitlines() if l.strip()]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for row in pool.map(lambda r:run_one(r,not args.collect),rows):
            print(*row,flush=True)

if __name__=='__main__':main()
