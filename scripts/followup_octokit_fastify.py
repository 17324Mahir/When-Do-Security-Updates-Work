"""Adjudicate eligibility for the Octokit and Fastify strata using only pre-CI evidence."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
import csv
import gzip
import json
import re
from collect_repositories import ROOT, write_csv
from followup_eligibility import api, lockdata, packed, run_one
from followup_enumerate import OUT as DISCOVERY
from followup_lineage import lineage

DIR=ROOT/'data/followup/eligibility'
ROWS=('repo pr created_at eligibility reason base_sha candidate_sha package advisory lockfile dep_path source').split()
def inventory(until):
    with gzip.open(DISCOVERY/'prs.jsonl.gz','rt') as f:
        return [row for line in f if (row:=json.loads(line))['repo'].split('/')[0] in ('fastify','octokit')
                and row['created_at']<=until]

def locks_from_changed(row):
    return [f for f in row['files'] if f.split('/')[-1] in ('package-lock.json','npm-shrinkwrap.json')]

def original(row,offline):
    sha=row.get('pre_force_sha') or row['first_sha']
    parent=row['first_parent']
    if row['first_force_at'] or not row['files_complete']:
        history=lineage(row,offline)
        sha,parent=history['opening_sha'],history['parent']
    return sha,parent

def consider(row,offline):
    code=row['repo'] + '#' + str(row['pr'])
    names=row['files']; bot=row['author'].lower()
    hint=bool(locks_from_changed(row) or any(n.rsplit('/',1)[-1]=='package.json' for n in names) or not row['files_complete'])
    if not hint:
        return dict(row,stage='no_npm_proposal',screen_reason='No package manifest or npm lockfile in changed paths, and no qualifying npm remediation proposal.')
    sha,parent=original(row,offline)
    if not sha or not parent:
        return dict(row,stage='unresolved',screen_reason='Original SHA not recoverable',candidate_sha=sha,base_sha=parent)
    route='repos/'+row['repo']+'/commits/'+sha
    def project(commit):
        return dict(sha=commit['sha'],parents=[p['sha'] for p in commit['parents']],files=[x['filename'] for x in commit.get('files',[])])
    first=api(route,offline,project)
    if first['sha']!=sha or first['parents'][0]!=parent:raise ValueError(code+' lineage')
    changes=first['files']
    observed=[n for n in changes if n.rsplit('/',1)[-1] in ('package-lock.json','npm-shrinkwrap.json')]
    manifests=[PurePosixPath(n) for n in changes if n.rsplit('/',1)[-1]=='package.json']
    paths=set(observed)
    if manifests and not observed:
        # Parent/root lockfiles can cover a changed workspace manifest even when the
        # proposal leaves them untouched. Probe every ancestor of each changed manifest.
        for folder in {d for m in manifests for d in m.parents}:
            for f in ['package-lock.json','npm-shrinkwrap.json']:
                location=str(folder/f)
                if lockdata(row['repo'],parent,location,offline)['status']==200:
                    paths.add(location)
    if not paths:
        return dict(row,stage='no_npm_proposal',base_sha=parent,candidate_sha=sha,screen_reason=(
                    'No baseline npm lockfile alongside the changed manifest or in its ancestors.' if manifests else
                    'Initial commit changed no npm manifest or npm lockfile.'))
    row=dict(row,base_sha=parent,candidate_sha=sha,lock_paths='|'.join(sorted(paths)))
    files=set(changes)
    relevant_message=(row['title']+' '+row['first_message']+' '+row.get('branch','')).lower()
    if bot in ('dependabot','dependabot[bot]','app/dependabot') and ('mergify/merge-queue' not in relevant_message):
        row['stage']='review'
    elif bot in ('renovate','renovate[bot]') and re.search(r'secur|vulnerab|GHSA-|CVE-|npm audit',row['title']+' '+row['first_message']+' '+row['branch'],re.I):
        row['stage']='review'
    else:
        row['stage']='manual'
    return row

OFFLINE_ADJUDICATION=True


def main():
    global OFFLINE_ADJUDICATION
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--until')
    parser.add_argument('--adjudicate',action='store_true')
    parser.add_argument('--collect',action='store_true')
    parser.add_argument('--workers',type=int,default=5)
    args=parser.parse_args()
    OFFLINE_ADJUDICATION=not args.collect
    if args.adjudicate:
        write_decisions();return
    if not args.until: parser.error('Specify --until for evidence collection')
    rows=inventory(args.until)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        material=list(pool.map(lambda r:consider(r,not args.collect),rows))
    path=DIR/'octokit-fastify-prefix.jsonl.gz'
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(gzip.compress(b''.join(packed(r)+b'\n' for r in material),mtime=0))
    reviews=[r for r in material if r['stage'] in ('review','manual')]
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for result in pool.map(lambda r:run_one(r,not args.collect),reviews):print(*result,flush=True)
    print(len(rows),'chronological openings in strata;',len(reviews),'lock or manifest reviews.')




def proposed_target(row):
    name=re.search(r'\bbump\s+([@\w./-]+)',row['title'],re.I)
    if name: return name[1].lower()
    name=re.search(r'update dependency ([@\w./-]+)',row['title'],re.I)
    return name[1].lower() if name else ''


def normalized_bounds(expr):
    """Bounds in Dependabot's normalized security updater definitions."""
    expr=expr.strip()
    lo=re.search(r'(?:^|\s)>=\s*([^ ]+)',expr)
    hi=re.search(r'(?:^|\s)<\s*([^ =][^ ]*)',expr)
    return (lo[1] if lo else '0',hi[1]) if hi else None


def prior_target(row,lock,job,pkg):
    from followup_eligibility import advisories
    from recent_panel import affected_version, intervals
    t=lock['targets'][pkg]
    infos={r['id']:r for r in advisories()[pkg]}
    ranges={normalized_bounds(expr) for a in job['definition'].get('security-advisories',[]) if a['dependency-name']==pkg for expr in a['affected-versions']}
    matches=[]
    for x in t['before']:
        for g in x['advisories']:
            r=infos[g]
            for entry in r['entries']:
                if any((lo,hi) in ranges for lo,kind,hi in intervals(entry) if kind=='fixed'):
                    matches.append((g,x))
                    break
    if not matches:
        # GitHub can record the last published affected version while OSV gives
        # the first fixed version. Compare the updater with the GitHub record.
        def normalize(expr):
            return ' '.join(expr.replace(',',' ').split())
        raw_ranges={normalize(expr) for adv in job['definition']['security-advisories'] if adv['dependency-name']==pkg for expr in adv['affected-versions']}
        for x in t['before']:
            for g in x['advisories']:
                route='advisories/'+g
                record=api(route,OFFLINE_ADJUDICATION,lambda i:{'id':i['ghsa_id'],'vulnerabilities':i['vulnerabilities'],'published':i['published_at']})
                if record['published']>row['created_at']: continue
                if any(v['package']['name']==pkg and normalize(v['vulnerable_version_range']) in raw_ranges for v in record['vulnerabilities']):
                    matches.append((g,x))
    if not matches:return None
    # Deterministic representative advisory; others can share these same versions.
    g,x=min(matches,key=lambda i:(i[0],len(i[1]['path']),i[1]['slot']))
    after=t['after']
    clearance=after is not None and all(not affected_version(infos[g],v)[0] for v in after.values())
    return g,x['path'],clearance


def decision(row):
    ref=f"{row['repo']}#{row['pr']}"
    res=dict(repo=row['repo'],pr=row['pr'],created_at=row['created_at'],decision='excluded',
             reason=row.get('screen_reason',''),package='',advisory='',base_sha=row.get('base_sha',''),candidate_sha=row.get('candidate_sha',''),
             lockfile='',intent_url='',evidence='',advisory_cleared='',dependency_path='')
    if row['stage']=='unresolved':
        res['decision']='unresolved';return res
    if row['stage']=='no_npm_proposal':return res
    file=DIR/'reviews'/row['repo'].replace('/','--')/(str(row['pr'])+'.json')
    if not file.exists():res.update(decision='unresolved',reason='Opening proposal metadata unavailable.');return res
    x=json.loads(file.read_bytes());res['evidence']=str(file.relative_to(ROOT))
    pkg=proposed_target(row)
    if row['author']!='dependabot':
        if '[security]' in row['title'].lower() and not any(pkg in l.get('targets',{}) for l in x['lockfiles']):
            res['reason']='Renovate security proposal addressed a direct dependency; no affected indirect target in the opening lockfile.'
        elif row['author']=='renovate' and row['branch'].startswith('renovate/'):
            res['reason']='Routine Renovate version or lock maintenance; no proposal-specific security request.'
        else:
            res.update(decision='unresolved',reason='Needs explicit human/remediation-intent review.')
        return res
    checked=[]
    for l in x['lockfiles']:
        folder=str(PurePosixPath(l['path']).parent).strip('./')
        for j in x['bot_jobs']:
            d=j['definition'];source=d.get('source') or {}
            directories={f.strip('./') for f in source.get('directories',[]) or [source.get('directory','')]}
            if folder not in directories:continue
            # Separate automated PRs can be created seconds apart. Match the creation
            # summary to this PR's own target and directory, independently of CI.
            creation=[a.lower() for a in d.get('created',[]) if re.match(r'\|\s*created\s*\|',a)]
            if not pkg or not any(re.search(r'(?:\|\s*|,\s*)'+re.escape(pkg)+r'\s*\(',s) for s in creation):continue
            checked.append(j)
            if d.get('security-updates-only') is not True:continue
            res['package']=pkg;res['intent_url']=j['url'];res['lockfile']=l['path']
            if pkg not in l.get('changed',[]) or pkg not in l.get('targets',{}):continue
            evidence=prior_target(row,l,j,pkg)
            if not evidence:continue
            g,dep_path,clear=evidence
            res.update(decision='eligible',reason='Security-only creation for the identified package and directory; matching published advisory and affected indirect package changed in initial proposal.',
                       advisory=g,advisory_cleared=str(clear).lower(),dependency_path=' > '.join(dep_path))
            return res
    if not checked:
        res.update(decision='unresolved',reason='Could not uniquely match the public updater creation summary to the opening PR.');return res
    if all(j['definition'].get('security-updates-only') is False for j in checked):
        res.update(reason='Original bot job requested a routine version update.');return res
    if res['intent_url'] and all(pkg not in l.get('targets',{}) for l in x['lockfiles']):
        res.update(reason='Named security update did not change an affected indirect installation of its target.');return res
    res.update(decision='unresolved',reason='Target or advisory did not match the historical bot range unambiguously.')
    return res


def check_opening_stack(row):
    """Validate the first submitted tree for counted bot proposals, including rebases."""
    repo, number = row['repo'], row['pr']
    route=f'repos/{repo}/pulls/{number}/commits?per_page=100'
    commits=api(route,OFFLINE_ADJUDICATION,lambda items:[{
        'sha':c['sha'],'committed':c['commit']['committer']['date'],
        'parents':[p['sha'] for p in c['parents']]} for c in items])
    if len(commits)==100:
        raise ValueError(f'Opening stack needs pagination: {repo}#{number}')
    # A single original Dependabot commit was created immediately prior to opening
    # for rewritten branches. Later rebases replace that single commit in the PR list.
    if row['candidate_sha'] not in [c['sha'] for c in commits]:
        history=lineage(row,OFFLINE_ADJUDICATION)
        assert len(commits)==1 and history['source']=='earliest_force_push_prior_head'
        assert row['candidate_sha']==history['opening_sha'] and row['base_sha']==history['parent']
        assert history['commit_time'] <= row['created_at']
        return
    opening=[c for c in commits if c['committed'] <= row['created_at']]
    assert opening and opening[0]['parents'][0]==row['base_sha'], (repo,number)
    if row['candidate_sha']!=opening[-1]['sha']:
        raise ValueError(f'First proposed tree differs for {repo}#{number}: {opening}')
    

def write_decisions():
    with gzip.open(DIR/'octokit-fastify-prefix.jsonl.gz','rt') as f: rows=[decision(json.loads(l)) for l in f]
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(check_opening_stack,(r for r in rows if r['decision']=='eligible')))
    write_csv(DIR/'octokit-fastify.csv',list(rows[0]),rows)
    from collections import Counter
    print(dict(Counter(r['decision'] for r in rows)))
    for r in rows:
        if r['decision']=='unresolved':print(r['repo'],r['pr'],r['reason'])


if __name__=='__main__':main()
