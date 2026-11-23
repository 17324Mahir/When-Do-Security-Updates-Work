"""Collect direct commit check-runs for a reviewer blind to primary labels."""
import csv
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
from pathlib import Path
import sys

from collect_repositories import ROOT
from recent_console import read_github

OUT=ROOT/'data/followup/independent'
SAMPLE=ROOT/'data/followup/sample.csv'
DIGEST='6920b76f6dd7f8e5ecbabd51cf1d075f50df03376c7fd51b4869f10eb15c5e80'

def gh(repo, suffix, offline):
    route=f'repos/{repo}/'+suffix
    return read_github(OUT/'sources'/hashlib.sha256(route.encode()).hexdigest(),route,offline)

def index(row,offline):
    repo=row['repo']
    out={}
    for stage,k in [('base','base_sha'),('proposal','candidate_sha')]:
        sha=row[k]
        proj=[]
        route=f'commits/{sha}/check-runs?per_page=100'
        checks=json.loads(gh(repo,route,offline))
        all_checks=checks['check_runs'][:]
        page=1
        while len(all_checks)<checks['total_count']:
            page+=1
            following=json.loads(gh(repo,route+f'&page={page}',offline))['check_runs']
            if not following:break
            all_checks.extend(following)
        for item in all_checks:
            if item['head_sha']==sha:
                proj.append({k:item[k] for k in ['id','name','conclusion','details_url','started_at']})
        out[stage]=proj
    return dict(rank=int(row['rank']),repo=repo,pr=int(row['pr']),checks=out)

def main(offline):
    assert hashlib.sha256(SAMPLE.read_bytes()).hexdigest()==DIGEST
    rows=list(csv.DictReader(SAMPLE.open()))[4::5]
    with ThreadPoolExecutor(max_workers=5) as ex:
        data=list(ex.map(lambda r:index(r,offline),rows))
    (OUT/'exact-checks.json').write_text(json.dumps(data,indent=2)+'\n')
    for case in data:
        print(case['rank'],case['repo'],[(arm,[(j['id'],j['name'],j['conclusion']) for j in jobs if not any(x in j['name'].lower() for x in ['codeql','dependabot','codecov'])][:16]) for arm,jobs in case['checks'].items()])


def review():
    from collections import Counter
    import re
    from collect_repositories import write_csv
    from followup_ci import Archive, signals, ANSI, STAMP
    from followup_eligibility import advisories
    from recent_panel import affected_version
    assert hashlib.sha256(SAMPLE.read_bytes()).hexdigest()==DIGEST
    sample=list(csv.DictReader(SAMPLE.open()))[4::5]
    # Preselected representative passing pairs, after independently inspecting
    # the source job inventory. npm CLI has a separate publish/pack job.
    pairs={5:[(110113339453,111134730196)],10:[(97958924038,111257806515)],
           20:[(107436293652,111781398958)],25:[(111697407711,112477971461),(111697407928,112477970882)],
           30:[(112110090143,114524215737)]}
    notes={5:'Both tree-matched installs, Vitest runs and builds passed; all eight files and 212 tests passed on each.',
           10:'Both npm installs and build/schema-build steps passed. The matching payload suite reported identical 273 validation successes.',
           15:'Opening changeset has no candidate integration jobs in the exact-commit or linked-revision searches. A vulnerable nested copy also remained. No attributable failing integration gate.',
           20:'Both npm installs and distribution package builds passed. Both logs reported 51/51 Jest tests.',
           25:'Both root Node 22 Linux suites passed with exactly the same 2,692 TAP subtest names as multisets. Both distribution dry runs built the docs and assembled the package tarballs.',
           30:'Matched package jobs installed, built both bundles and passed all 212 Vitest tests in eight files on each checkout.'}
    final=[]
    for row in sample:
        rank=int(row['rank']);repo=row['repo'];api=Archive(repo,False)
        source=json.loads((ROOT/row['evidence']).read_bytes())
        if 'lockfiles' in source:
            cleared=True
            for pkg in row['package'].split('|'):
                recs={r['id']:r for r in advisories()[pkg]}
                target=next(lock for lock in source['lockfiles'] if lock['path']==row['lockfile'])['targets'][pkg]
                for advisory in row['advisory'].split('|'):
                    cleared &= not any(affected_version(recs[advisory],v)[0] for v in target['after'].values())
        else:
            cleared=all(not t['remaining'] for t in source['targets'])
        file=ROOT/'data/followup/ci/cases'/repo/row['pr']/'index.json'
        idx=json.loads(file.read_bytes()); links={'baseline':[],'candidate':[]}
        for pnum,pair in enumerate(pairs.get(rank,[])):
            raw_arms=[]
            for arm,jid in zip(('baseline','candidate'),pair):
                src=next(j for j in idx[arm]['jobs'] if j['id']==jid)
                assert src['conclusion']=='success' and src['id']==jid
                code,raw=api.get(f'actions/jobs/{jid}/logs')
                assert code==200
                log=ANSI.sub('',raw.decode('utf-8-sig'));raw_arms.append(log)
                checked=signals(raw,repo)['checkout']
                assert any(api.tree(sha)==idx[arm]['tree'] for sha in checked)
                links[arm].append(src['url'])
                if rank in (5,30):
                    assert '212 passed (212)' in log and 'npm run build' in log and 'npm ci' in log
                elif rank==10:
                    assert 'npm run build:schema' in log and 'tsx test.mts' in log and 'npm ci' in log
                elif rank==20:
                    assert '51 passed, 51 total' in log and 'npm run package' in log and 'npm ci' in log
                elif rank==25 and pnum==0:
                    assert 'node . test --ignore-scripts' in log and 'added 855 packages' in log
                elif rank==25:
                    assert 'npm notice run node . run build -w docs' in log and 'npm notice Tarball Details' in log
            if rank==10 or rank==25 and pnum==0:
                prefix='✅ Payload ' if rank==10 else '# Subtest: '
                sets=[Counter(l for line in log.splitlines() if (l:=STAMP.sub('',line).strip()).startswith(prefix)) for log in raw_arms]
                assert sets[0]==sets[1] and sum(sets[0].values())==(273 if rank==10 else 2692)
        if rank==15:
            assert not cleared and not idx['candidate']['jobs']
            links['baseline']=[f"https://github.com/{repo}/commit/{row['base_sha']}/checks"]
            links['candidate']=[f"https://github.com/{repo}/commit/{row['candidate_sha']}/checks"]
        else:assert cleared
        final.append(dict(rank=rank,repo=repo,pr=row['pr'],outcome='UNKNOWN' if rank==15 else 'SUCCESS',
            gate='unknown' if rank==15 else 'success',reason=notes[rank],baseline_ci='|'.join(links['baseline']),
            candidate_ci='|'.join(links['candidate']),evidence=str(file.relative_to(ROOT))))
    write_csv(ROOT/'data/followup/independent_review.csv',list(final[0]),final)
    print('Rebuilt six independent reviews from archived public evidence.')

if __name__=='__main__':
    if '--review' in sys.argv:review()
    else:main('--collect' not in sys.argv)
