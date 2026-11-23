"""Collect or recheck the retained CI for jQuery's grouped security PR 5926."""
import argparse
import json
import re
from concurrent.futures import ThreadPoolExecutor

from collect_repositories import ROOT, capture, write_csv
from recent_console import read_github
from reconstruct_graph import reconstruct
from collect_advisories import npm_intervals
from match_advisories import matching_fixes

OUT = ROOT/'data/recent_round/jquery-5926'
REPO = 'jquery/jquery'
PR = 5926
ARMS = {
    'baseline': ('70b37de601f9d4626e6674a0aa36f49e06b537ad', 43926531741, 43926531897, 133507383021, 133507382853),
    'candidate': ('146084e660418c69acd14c72e77bfdf2cf6f9cb7', 43932679219, 43932679082, 133528971314, 133528970944)
}
ADVISORIES = ('GHSA-6j4f-fj2g-mc7p','GHSA-qhr7-859c-m2p7','GHSA-q2hr-2g5m-vwhr')


def evidence(key, route, offline):
    return read_github(OUT / "api" / key, route, offline)


def arm_data(item,offline):
    arm,(sha,node_run,browser_run,node_job,browser_job)=item
    prefix=f'repos/{REPO}/'
    commit=json.loads(evidence(arm+'-commit',prefix+'commits/'+sha,offline))
    assert commit['sha']==sha
    date=commit['commit']['committer']['date']
    src={}
    for name in ('package','package-lock'):
        folder=OUT/arm/name
        if offline and not folder.exists():
            raise FileNotFoundError(folder)
        source,_=capture(folder,name+'.json',f'https://raw.githubusercontent.com/{REPO}/{sha}/{name}.json')
        src[name]=json.loads(source.read_bytes())
    g,_,summary=reconstruct(src['package'],src['package-lock'],dict(repo_id=REPO,snapshot_id=sha,commit_sha=sha))
    assert summary['status']=='resolved'
    relevant=[e for e in g if e['package_name']=='brace-expansion']
    assert relevant and all(e['registry_eligible']=='true' and e['is_direct']=='false' for e in relevant)
    versions=sorted({e['installed_version'] for e in relevant})
    suites={}
    for name,rid,jid in [('Node',node_run,node_job),('Browser Tests',browser_run,browser_job)]:
        run=json.loads(evidence(f'{arm}-{rid}',prefix+f'actions/runs/{rid}',offline))
        jobs=json.loads(evidence(f'{arm}-{rid}-jobs',prefix+f'actions/runs/{rid}/jobs?per_page=100',offline))['jobs']
        assert (run['head_sha'], run['event'], run['conclusion'], run['name'])==(sha,'push','success',name)
        assert all(j['head_sha']==sha and j['conclusion']=='success' for j in jobs)
        job=next(j for j in jobs if j['id']==jid)
        log=evidence(str(jid),prefix+f'actions/jobs/{jid}/logs',offline).decode('utf-8-sig')
        log=re.sub(r'\x1b\[[0-9;]*[A-Za-z]','',log)
        assert re.search(r'git log -1 --format=%H\s*\n[^\n]*'+sha,log), (arm,job['name'],'checkout')
        assert '##[group]Run npm ci' in log and re.search(r'added [\d,]+ packages',log)
        assert re.search(r'jquery\.js v[^\n]*'+sha[:7]+r' created\.',log)
        passed=sorted(re.findall(r' (\d+ passed\. \d+ skipped\.)\s*$',log,re.M))
        contracts=re.findall(r' (\d+) passing \(',log)
        if name=='Node':
            assert contracts==['872','872'] and passed==['14 passed. 1 skipped.']
        else:
            assert passed==['1189 passed. 0 skipped.','1190 passed. 0 skipped.']
        lines=[l for l in log.splitlines() if re.search(r'npm ci(?:\s|$)|added [\d,]+ packages|[\d,]+ passing \(|[\d,]+ passed|[\d,]+ failed|Tests completed|test results|assertions|test:browserless|test:browser --|build:main|jquery\.js v',l,re.I)]
        suites[name]=dict(job=jid,run=rid,matrix=sorted(j['name'] for j in jobs),
                          steps=[s['name'] for s in job['steps'] if s['conclusion']=='success'],lines=lines)
    return dict(sha=sha,date=date,versions=versions,manifest=src['package'],
                commit=commit,suites=suites)


def main(offline):
    pr=json.loads(evidence('pr',f'repos/{REPO}/pulls/{PR}',offline))
    with ThreadPoolExecutor(max_workers=2) as pool:
        bundle=dict(zip(ARMS,pool.map(lambda t:arm_data(t,offline),ARMS.items())))
    base,head=bundle.values()
    assert pr['merged'] and pr['merge_commit_sha']==head['sha'] and 'npm-security group' in pr['title']
    assert [x['sha'] for x in head['commit']['parents']]==[base['sha']]
    assert {f['filename'] for f in head['commit']['files']}=={'package.json','package-lock.json'}
    assert {k for k in base['manifest'].keys()|head['manifest'].keys()
            if base['manifest'].get(k)!=head['manifest'].get(k)}=={'devDependencies'}
    for name in base['suites']:
        assert base['suites'][name]['matrix']==head['suites'][name]['matrix']
        assert base['suites'][name]['steps']==head['suites'][name]['steps']
    advisory_rows=[]
    for ghsa in ADVISORIES:
        directory=OUT/'advisories'/ghsa
        if offline and not directory.exists():
            raise FileNotFoundError(directory)
        path,_=capture(directory,'advisory.json','https://api.osv.dev/v1/vulns/'+ghsa)
        rec=json.loads(path.read_bytes())
        assert rec['id']==ghsa and rec['published']<base['date'] and not rec.get('withdrawn')
        ranges=npm_intervals(rec,'brace-expansion')
        old=[v for v in base['versions'] if matching_fixes(v,ranges)]
        new=[v for v in head['versions'] if matching_fixes(v,ranges)]
        assert old and not new, (ghsa,old,new)
        advisory_rows.append(dict(advisory=ghsa,package='brace-expansion',affected_before='|'.join(old),
                                  versions_before='|'.join(base['versions']),versions_after='|'.join(head['versions']),
                                  affected_after='none',published=rec['published']))
    write_csv(OUT/'advisories.csv',list(advisory_rows[0]),advisory_rows)
    for arm,source in bundle.items():
        (OUT/arm/'console-summary.json').write_text(json.dumps(source['suites'],indent=2)+'\n')
    print('Verified revisions, advisory clearances, matched CI job matrices and console checkout identities.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline',action='store_true')
    main(parser.parse_args().offline)
