"""Verify npm CLI's scoped shipping gates or establish why its opening revision cannot be labeled."""
import argparse
import csv
import json
import re
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from collect_repositories import ROOT, write_csv
from followup_ci import ANSI, STAMP, Archive, artifact, fetch_console, frozen_rows, json_file

OUT=ROOT/'data/followup'
def samples():
    digest=json.loads((OUT/'sample_receipt.json').read_bytes())['sample_sha256']
    return [r for r in frozen_rows(OUT/'sample.csv',digest) if r['repo']=='npm/cli']

def collect(row,online):
    directory=artifact(row,'index.json').parent
    index=json.loads((directory/'index.json').read_bytes())
    api=Archive(row['repo'],online)
    jobs={}
    for name in ['Publish Dry-Run','Smoke Tests','Test - Linux - 20.17.0','Test - Linux - 22.9.0','Test - Linux - 24.15.0','Test - Linux - 24.x']:
        pair={}
        for arm,s in index.items():
            hits=[j for j in s['jobs'] if j['name']==name and j['workflow']=='CI' and j['conclusion'] not in ('cancelled','skipped')]
            hits.sort(key=lambda j:(j['head_sha']!=s['revision'],j['event']!='push',j['id']))
            if hits:pair[arm]=hits[0]
        if len(pair)==2:
            jobs[name]={arm:fetch_console(api,j,index[arm]['tree']) for arm,j in pair.items()}
    json_file(directory/'npm-gates.json',jobs)
    return row['pr'],[(name,[a.get('tree_match') for a in pair.values()]) for name,pair in jobs.items()]
def verify():
    api=Archive('npm/cli',False)
    out=[]
    for row in samples():
        path=artifact(row,'index.json')
        index=json.loads(path.read_bytes())
        pr=int(row['pr'])
        expected={10088:('24.15.0',124,'12.2.0'),10089:('20.17.0',126,'11.21.0')}
        if pr in expected:
            node,count,version=expected[pr]
            gates_file=path.parent/'npm-gates.json'
            gates=json.loads(gates_file.read_bytes())
            urls=[[],[]]
            checks=[]
            for lane, n in [('Test - Linux - '+node,count),('Smoke Tests',7),('Publish Dry-Run',0)]:
                suite=[]
                for i, arm in enumerate(('baseline','candidate')):
                    summary=gates[lane][arm]
                    job=next(j for j in index[arm]['jobs'] if j['id']==summary['id'])
                    transcript=api.get(f"actions/jobs/{job['id']}/logs")[1]
                    assert summary['tree_match'] and fetch_console(api,job,index[arm]['tree'])==summary
                    assert job['conclusion']=='success' and row['advisory_cleared']=='true'
                    lines=[STAMP.sub('',ANSI.sub('',l)).rstrip() for l in transcript.decode('utf-8-sig','replace').splitlines()]
                    assert any('Run node scripts/resetdeps.js' in l for l in lines) and re.search(r'added \d+ packages', '\n'.join(lines))
                    if n:
                        names={m[1] for l in lines if (m:=re.match(r'^ok \d+ - (test/\S+?)(?:\s|$)',l))}
                        assert len(names)==n and f'1..{n}' in lines
                        suite.append(names)
                    else:
                        assert any(l.endswith('node . run build -w docs') for l in lines)
                        assert f'npm notice filename: npm-{version}-smoke.0.tgz' in lines
                    urls[i].append(job['url'])
                if n:
                    assert suite[0]==suite[1]
                    checks.append(dict(lane=lane,matched_passing_test_files=sorted(suite[0])))
            source=path.parent/'npm-verification.json'
            json_file(source,dict(original_pull_request=pr,source=str(gates_file.relative_to(ROOT)),
                        matched_suites=checks,production_clearance_source=row['evidence'],packaged_version=version))
            out.append(dict(rank=row['rank'],repo=row['repo'],pr=pr,outcome='SUCCESS',gate='success',
                            reason=f'Five production targets cleared in the root lockfile. The same {count} CLI test files and seven smoke test files passed. Both revisions built the docs and packaged npm {version}.',
                            baseline_ci='|'.join(urls[0]),candidate_ci='|'.join(urls[1]),evidence=str(source.relative_to(ROOT))))
        else:
            candidate=index['candidate']
            assert not [j for j in candidate['jobs'] if j['workflow']=='CI']
            run=next(r for r in candidate['runs'] if r['name']=='CI')
            base=next(j for j in index['baseline']['jobs'] if j['workflow']=='CI' and j['conclusion']=='success' and j['event']=='push' and j['name'].startswith('Test - Linux'))
            reason='The initial upstream CI run reported failure and exposed zero jobs in its jobs endpoint. No attributable install, build or test failure could be verified.'
            if row['advisory_cleared']=='false':
                reason+=' The initial root lockfile also retained a targeted affected copy.'
            out.append(dict(rank=row['rank'],repo=row['repo'],pr=pr,outcome='UNKNOWN',gate='no_candidate_job',
                reason=reason,baseline_ci=base['url'],candidate_ci=run['html_url'],evidence=str(path.relative_to(ROOT))))
    write_csv(OUT/'ci/npm-outcomes.csv',list(out[0]),out)
    return out

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--online',action='store_true');cli.add_argument('--only');cli.add_argument('--verify',action='store_true')
    args=cli.parse_args()
    if args.verify:
        for r in verify():print(r['rank'],r['outcome'],r['gate'])
        return
    rows=[r for r in samples() if not args.only or r['pr'] in args.only.split(',')]
    with ThreadPoolExecutor(max_workers=4) as workers:
        for r in workers.map(lambda row:collect(row,args.online),rows):print(r,flush=True)
if __name__=='__main__':main()
