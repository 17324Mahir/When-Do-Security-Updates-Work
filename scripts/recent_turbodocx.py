"""Verify a security PR's two candidate revisions against a passing baseline and package-file restoration."""
import argparse
import json
import re
from concurrent.futures import ThreadPoolExecutor

from collect_repositories import ROOT, capture, write_csv
from recent_console import read_github
from reconstruct_graph import reconstruct
from recent_panel import load_panel, affected_version

OUT=ROOT/'data/recent_round/turbodocx-46'
REPO='TurboDocx/n8n-nodes-turbodocx'
ARMS={
 'baseline':('663329fd37213f7beac311ca6885a7b5b8dd4b69',37341873673,111870680769,'success'),
 'overrides':('8cd9fc6c1bc13995c78f9cdac78f5964fc1b3ea3',38391694686,115276790616,'failure'),
 'parents':('db47e49e3d9703585d537767db6d11609fd1670a',38393877858,115284094955,'failure'),
 'restored':('5fa63e2bb6aa2fabc54b665801e2690fcc35c65f',38394526123,115286249602,'success')
}


def gh(key, route, offline):
    return read_github(OUT / "raw" / key, route, offline)


def inspect(pair,offline):
    key,(sha,rid,jid,expected)=pair
    api=f'repos/{REPO}/'
    run=json.loads(gh(key+'-run',api+f'actions/runs/{rid}',offline))
    job=json.loads(gh(key+'-job',api+f'actions/jobs/{jid}',offline))
    commit=json.loads(gh(key+'-commit',api+'commits/'+sha,offline))
    log=gh(key+'-log',api+f'actions/jobs/{jid}/logs',offline).decode('utf-8-sig')
    log=re.sub(r'\x1b\[[0-9;]*[A-Za-z]','',log)
    assert (run['head_sha'],run['conclusion'],run['name'])==(sha,expected,'CI')
    assert (job['id'],job['run_id'],job['head_sha'],job['conclusion'])==(jid,rid,sha,expected)
    assert (commit['sha'],job['name'])==(sha,'build')
    checkout=re.search(r'git log -1 --format=%H\s*\n[^\n]*?([0-9a-f]{40})',log)[1]
    tested=json.loads(gh(key+'-checkout',api+'commits/'+checkout,offline)) if sha!=checkout else commit
    assert commit['commit']['tree']['sha']==tested['commit']['tree']['sha']
    pkgs={}
    for name in ('package','package-lock'):
        folder=OUT/'inputs'/key/name
        if offline and not folder.exists(): raise FileNotFoundError(folder)
        path,_=capture(folder,name+'.json',f'https://raw.githubusercontent.com/{REPO}/{checkout}/{name}.json')
        pkgs[name]=json.loads(path.read_bytes())
    g,_,s=reconstruct(pkgs['package'],pkgs['package-lock'],dict(repo_id=REPO,snapshot_id=checkout,commit_sha=checkout))
    versions={}
    for e in g:
        if e['is_direct']=='false' and e['registry_eligible']=='true':
            versions.setdefault(e['package_name'],set()).add(e['installed_version'])
    diag=[l.split('Z ',1)[-1] for l in log.splitlines() if re.search(r'npm error (Invalid|Missing)|no-overrides-field|Process completed with exit code|Tests:.*passed|Test Suites:|[0-9]+ tests? passed',l,re.I)]
    lodash_edges=[e for e in g if e['package_name']=='lodash']
    assert lodash_edges and all(e['is_direct']=='false' and e['registry_eligible']=='true' for e in lodash_edges)
    return dict(key=key,sha=sha,tested_sha=checkout,tree=commit['commit']['tree']['sha'],
                parents=[p['sha'] for p in commit['parents']],created=commit['commit']['committer']['date'],
                files=[f['filename'] for f in commit['files']],graph_status=s['status'],versions=versions,
                lodash_paths={e['installed_version']:e['dependency_path'] for e in lodash_edges},
                workflow=run['workflow_id'],steps=[(s['name'],s['conclusion']) for s in job['steps']],diagnostics=diag)


def main(offline):
    root=f'repos/{REPO}/'
    pr=json.loads(gh('pr',root+'pulls/46',offline))
    assert pr['head']['sha']==ARMS['restored'][0] and 'Dependabot' in pr['title'] and 'overrides' in pr['body']
    with ThreadPoolExecutor(max_workers=3) as pool:
        arms={r['key']:r for r in pool.map(lambda p:inspect(p,offline),ARMS.items())}
    baseline,restored=arms['baseline'],arms['restored']
    assert baseline['tree']==restored['tree']
    assert len({v['workflow'] for v in arms.values()})==1
    assert all(v['graph_status']=='resolved' for v in arms.values())
    for name,parent in [('overrides','baseline'),('parents','overrides'),('restored','parents')]:
        assert arms[name]['parents']==[arms[parent]['sha']]
        assert set(arms[name]['files']) <= {'package-lock.json','package.json'}
    for control in [baseline,restored]:
        assert all(v=='success' for _,v in control['steps'])
    rows=[]
    for key,gate,diagnostic,binary in [('overrides','Run n8n community-node scan','@n8n/community-nodes/no-overrides-field','UNKNOWN'),
                                      ('parents','Install dependencies','Missing: ignore@7.0.12 from lock file','0')]:
        cand=arms[key]
        ghsa='GHSA-xxjr-mmjv-4gpg'
        advisory=load_panel('recent',cand['created'])[('lodash',ghsa)]
        affected=lambda arm: sorted(v for v in arm['versions']['lodash'] if affected_version(advisory,v)[0])
        assert affected(baseline)==['4.17.21'] and affected(cand)==[]
        assert [s for s,conclusion in cand['steps'] if conclusion=='failure']==[gate]
        assert any(diagnostic in line for line in cand['diagnostics'])
        assert [s for s,_ in baseline['steps'] if not s.startswith('Post')]==[s for s,_ in cand['steps'] if not s.startswith('Post')]
        job_url=lambda arm:f'https://github.com/{REPO}/actions/runs/{ARMS[arm][1]}/job/{ARMS[arm][2]}'
        rows.append(dict(repo=REPO,pr=46,case=key,baseline_sha=baseline['sha'],candidate_sha=cand['sha'],
            tested_candidate_sha=cand['tested_sha'],restoration_sha=restored['sha'],package='lodash',advisory=ghsa,
            path=baseline['lodash_paths']['4.17.21'],affected_before='4.17.21',after_versions='|'.join(sorted(cand['versions']['lodash'])),
            candidate_lock_clears_advisory='1',failed_step=gate,diagnostic=diagnostic,strict_label=binary,
            baseline_ci=job_url('baseline'),candidate_ci=job_url(key),restored_ci=job_url('restored')))
    write_csv(OUT/'outcomes.csv',list(rows[0]),rows)
    print('Verified both October 13 candidates, their tested trees, the successful controls and the two distinct failed gates.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--offline',action='store_true')
    main(p.parse_args().offline)
