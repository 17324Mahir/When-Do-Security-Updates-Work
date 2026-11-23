"""Verify an original Dependabot update and its independently published grouped alternative."""
import argparse
import json
import re
from concurrent.futures import ThreadPoolExecutor

from collect_repositories import ROOT, capture, write_csv
from recent_console import read_github
from recent_panel import load_panel, affected_version
from reconstruct_graph import reconstruct

REPO = 'Kyonax/org2html'
OUT = ROOT / 'data/recent_round/org2html'
ADVISORY = 'GHSA-q2hr-2g5m-vwhr'
ARMS = {
    'baseline': ('6c1435f34640e7d68c460d9c7ec62e0be3a3b16f', 36227075751, 108363043476, 108363043421),
    'pr-21': ('c981fab617fd798eebebc4db3fd57db078df1d2c', 39127799611, 117676497266, 117676497567),
    'pr-24': ('8bf6f444e35756896b8112575500dfb1d8e2ef94', 44784789232, 136456636298, 136456636543),
}


def gh(folder, endpoint, offline):
    return read_github(OUT / 'raw' / folder, f'repos/{REPO}/{endpoint}', offline)


def load_arm(name, offline):
    sha, rid, build, vitest = ARMS[name]
    run = json.loads(gh(f'run-{rid}', f'actions/runs/{rid}', offline))
    jobs = json.loads(gh(f'jobs-{rid}', f'actions/runs/{rid}/jobs?per_page=100', offline))['jobs']
    commit = json.loads(gh('commit-'+name, 'commits/'+sha, offline))
    expected = 'failure' if name=='pr-21' else 'success'
    assert run['head_sha']==sha and run['conclusion']==expected and run['name']=='CI'
    verify = []
    for jid, role in [(build,'Production build'),(vitest,'Vitest')]:
        job = next(j for j in jobs if j['id']==jid)
        assert (job['name'],job['head_sha'],job['conclusion'])==(role,sha,expected)
        text = gh(f'log-{jid}',f'actions/jobs/{jid}/logs',offline).decode('utf-8-sig')
        text = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', text)
        checkout = re.search(r'git log -1 --format=%H\s*\n[^\n]*?([0-9a-f]{40})',text)[1]
        assert 'npm ci' in text
        verify.append(dict(role=role,job=jid,url=job['html_url'],checkout=checkout,steps=[(s['name'],s['conclusion']) for s in job['steps']],
            log_lines=[l.split('Z ',1)[-1] for l in text.splitlines() if re.search(r'Missing:|npm error Invalid:|Test Files|Tests +[0-9]|process exited|built in|added [0-9]+ packages|build success',l,re.I)][:110]))
    test_sha = verify[0]['checkout']
    assert all(j['checkout']==test_sha for j in verify)
    tested = json.loads(gh('tested-'+name,'commits/'+test_sha,offline)) if test_sha!=sha else commit
    assert tested['commit']['tree']['sha']==commit['commit']['tree']['sha']
    manifests = {}
    for f in ('package','package-lock'):
        directory = OUT / 'inputs' / name / f
        if offline and not directory.exists(): raise FileNotFoundError(directory)
        path,_ = capture(directory,f+'.json',f'https://raw.githubusercontent.com/{REPO}/{test_sha}/{f}.json')
        manifests[f]=json.loads(path.read_bytes())
    edges,_,summary = reconstruct(manifests['package'],manifests['package-lock'],dict(repo_id=REPO,commit_sha=test_sha,snapshot_id=test_sha))
    copies=[e for e in edges if e['package_name']=='brace-expansion']
    assert summary['status']=='resolved' and copies and all(e['registry_eligible']=='true' and e['is_direct']=='false' for e in copies)
    return dict(sha=sha, test_sha=test_sha, parent=[p['sha'] for p in commit['parents']],
                files=[f['filename'] for f in commit['files']], jobs=verify,
                versions=sorted({e['installed_version'] for e in copies}), scripts=manifests['package'].get('scripts'),
                edges=copies, date=commit['commit']['committer']['date'],workflow=run['workflow_id'])


def main(offline):
    with ThreadPoolExecutor(max_workers=3) as pool:
        arms=dict(zip(ARMS,pool.map(lambda a:load_arm(a,offline),ARMS)))
    baseline,failed,repaired=arms.values()
    pr21=json.loads(gh('pr-21','pulls/21',offline))
    pr24=json.loads(gh('pr-24','pulls/24',offline))
    assert pr21['head']['sha']==failed['sha'] and pr24['head']['sha']==repaired['sha']
    assert 'security' in pr24['title'].lower() and '/pull/21' in pr24['body']
    advisory=load_panel('recent',failed['date'])[('brace-expansion',ADVISORY)]
    rows=[]
    for key in ['pr-21','pr-24']:
        r=arms[key]
        assert r['parent']==[baseline['sha']]
        assert set(r['files']) <= {'package.json','package-lock.json'}
        assert r['workflow']==baseline['workflow'] and r['scripts']==baseline['scripts']
        affected=lambda arm:sorted(v for v in arm['versions'] if affected_version(advisory,v)[0])
        assert affected(baseline)==['1.1.18','2.1.4'] and not affected(r)
        if key=='pr-21':
            assert all([step for step, result in j['steps'] if result=='failure']==['Run npm ci']
                       and 'npm error Missing: esbuild@0.28.2 from lock file' in j['log_lines'] for j in r['jobs'])
        for green in [baseline]+([r] if key=='pr-24' else []):
            assert any('Build success' in line for line in green['jobs'][0]['log_lines'])
            suite=' '.join(green['jobs'][1]['log_lines'])
            assert re.search(r'Test Files\s+73 passed \(73\)',suite)
            assert re.search(r'Tests\s+780 passed \(780\)',suite)
        rows.append(dict(repo=REPO, pr=key[3:], baseline_sha=baseline['sha'], candidate_sha=r['sha'],
             tested_sha=r['test_sha'],advisory=ADVISORY,package='brace-expansion',
             affected_before='|'.join(affected(baseline)),affected_after='|'.join(affected(r)) or 'none',
             baseline_build=baseline['jobs'][0]['url'],baseline_tests=baseline['jobs'][1]['url'],
             candidate_build=r['jobs'][0]['url'],candidate_tests=r['jobs'][1]['url'],
             strict_label='0' if key=='pr-21' else '1'))
    for name,r in arms.items():
        (OUT/'inputs'/name/'console-summary.json').write_text(json.dumps(r['jobs'],indent=2)+'\n')
    write_csv(OUT/'outcomes.csv',list(rows[0]),rows)
    print('Verified two sibling security PRs, one failed install and one successful install, build and 780-test suite.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline',action='store_true')
    main(parser.parse_args().offline)
