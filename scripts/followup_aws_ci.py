"""Adjudicate fourteen preselected AWS PRs from their upstream, revision-paired evidence."""
import argparse
import csv
import hashlib
import json
import re
from pathlib import Path
from collect_repositories import ROOT, write_csv
from followup_ci import Archive, artifact, fetch_console, frozen_rows, json_file, ANSI, OUT
from followup_eligibility import lockdata

SAMPLE=ROOT/'data/followup/sample.csv'
DIGEST='6920b76f6dd7f8e5ecbabd51cf1d075f50df03376c7fd51b4869f10eb15c5e80'
CASES={
 5:(110113339453,111134730196,212),6:(111134730196,111135111837,212),
 18:(111776867750,111778251588,32),19:(107436293652,111781363740,51),
 20:(107436293652,111781398958,51),21:(107385742871,111784097530,45),
 22:(112097857577,112104333994,212),23:(112097857577,112104337461,212),
 30:(112110090143,114524215737,212),
}
FIELDS='rank repo pr outcome gate reason baseline_ci candidate_ci evidence'.split()
def commit_url(row,arm):
    return f"https://github.com/{row['repo']}/commit/{row[arm]}"

def switched_branch(row,job,log,expected,api):
    command=re.search(r'^(\S+) gh pr checkout (\d+)\s*$',log,re.M)
    if not command:return None
    time,num=command.groups()
    path=ROOT/'data/followup/lineage'/row['repo']/num
    raw=(path/'timeline.json').read_bytes()
    rec=json.loads((path/'timeline-receipt.json').read_bytes())
    assert rec['sha256']==hashlib.sha256(raw).hexdigest()
    meta=json.loads(raw)['data']['repository']['pullRequest']
    assert meta['url'].lower()==f"https://github.com/{row['repo']}/pull/{num}".lower()
    future=[ev for ev in meta['timelineItems']['nodes'] if ev['createdAt']>=time[:19]+'Z']
    tip=future[0]['beforeCommit']['oid'] if future else meta['headRefOid']
    ancestry=[]
    for _ in range(50):
        c=api.json('git/commits/'+tip)
        assert c['sha']==tip
        ancestry.append(dict(commit=tip,date=c['committer']['date'],tree=c['tree']['sha']))
        if c['committer']['date']<=time[:19]+'Z':break
        assert len(c['parents'])==1
        tip=c['parents'][0]['sha']
    assert ancestry[-1]['tree']==expected and ancestry[-1]['date']<=time[:19]+'Z'
    return dict(job=job['id'],branch_pr=int(num),checkout_time=time,branch_tip_at_checkout=tip,
                expected_tree=expected,ancestry=ancestry,timeline=str(path.relative_to(ROOT)))


def positives(row,idx,api,spec):
    baseline,candidate,count=spec
    assert row['advisory_cleared']=='true'
    source=api.json(f"commits/{row['candidate_sha']}?per_page=100")
    assert source['parents'][0]['sha']==row['base_sha']
    files={f['filename'] for f in source['files']}
    assert files <= {'package-lock.json','package.json'} and 'package-lock.json' in files
    scripts=[lockdata(row['repo'],row[arm],'package.json',True)['file']['scripts']
             for arm in ('base_sha','candidate_sha')]
    assert scripts[0]==scripts[1]
    arms=[]
    for arm,jid in (('baseline',baseline),('candidate',candidate)):
        job=next(x for x in idx[arm]['jobs'] if x['id']==jid)
        tree=idx[arm]['tree']
        info=fetch_console(api,job,tree)
        assert job['conclusion']=='success' and info.get('tree_match')
        raw=api.get(f'actions/jobs/{jid}/logs')[1]
        log=ANSI.sub('',raw.decode('utf-8-sig'))
        branch=switched_branch(row,job,log,tree,api)
        assert 'npm ci' in log and re.search(r'added [0-9]+ packages',log)
        if 'configure-aws' in row['repo']:
            assert re.search(rf'Tests\s+{count} passed \({count}\)',log)
            assert '> tsc' in log and 'npm run lint && vitest run && npm run build' in log
            build='TypeScript'
        else:
            assert re.search(rf'Tests:\s+{count} passed, {count} total',log)
            assert 'npm run package' in log and 'ncc: Compiling file index.js' in log and re.search(r'kB\s+\[[^\]]+\] - ncc',log)
            build='ncc distribution'
        arms.append(dict(job=job['url'],result='success',tree=tree,source_revision=idx[arm]['revision'],
                         checkout=info['checkout'],subsequent_checkout=branch,full_log_sha256=hashlib.sha256(raw).hexdigest(),
                         tests_passed=count,build=build))
    return ('SUCCESS','install_build_test',f'Both verified trees passed npm ci, {build} compilation and the unchanged {count}-test suite; named advisory cleared.',
            arms[0]['job'],arms[1]['job'],dict(arms=arms,files=sorted(files),package_scripts=scripts[0]))


def unknowns(row,idx,api):
    rank=int(row['rank']);b=idx['baseline'];c=idx['candidate']
    if rank in (1,2):
        assert not b['jobs'] and not c['jobs'] and not (api.json('contents/.github/workflows?ref='+row['candidate_sha']) or [])
        assert all(i['name']=='CodeQL' for i in b['external']+c['external'])
        def ref(arm,key):return (arm['external'][0]['url'] if arm['external'] else commit_url(row,key))
        return 'UNKNOWN','no_project_ci','Only CodeQL was reported. No project install, bundle or tests were retained on either revision.',ref(b,'base_sha'),ref(c,'candidate_sha'),dict(external_baseline=b['external'],external_candidate=c['external'])
    if rank in (24,27):
        assert b['jobs'] and all(j['conclusion']=='skipped' for j in b['jobs'])
        commit=api.json('commits/'+row['base_sha'])
        assert commit['commit']['message']=='(chore) updating dist' and {f['filename'] for f in commit['files']}=={'dist/index.js','dist/index.js.map'}
        job=next(j for j in c['jobs'] if j['name']=='Run Unit Tests')
        info=fetch_console(api,job,c['tree'])
        assert info['tree_match'] and any('223 passed, 223 total' in t for t in info['outcomes'])
        why='Candidate passed 223 tests. The parent is a generated distribution commit with only a skipped job; its producer ran tests before regenerating the committed files.'
        return 'UNKNOWN','baseline_ci',why,b['jobs'][0]['url'],job['url'],dict(parent_files=[f['filename'] for f in commit['files']],parent_jobs=b['jobs'],candidate=info)
    assert rank==29 and row['advisory_cleared']=='false'
    base=[j for j in b['jobs'] if j['name']=='npm test']
    assert base and all(j['conclusion']=='success' and not j['steps'] for j in base)
    for j in base:
        assert api.get(f"actions/jobs/{j['id']}/logs")[0]==410
        assert not api.json('check-runs/'+str(j['id']))['output']['summary']
    bad=next(j for j in c['jobs'] if j['name']=='npm test')
    info=fetch_console(api,bad,c['tree'])
    raw=api.get(f"actions/jobs/{bad['id']}/logs")[1].decode('utf-8-sig')
    assert info['tree_match'] and bad['conclusion']=='failure' and "Cannot find module '@actions/http-client' from 'test/setup.test.js'" in raw and '0 total' in raw
    exact=next(j for j in base if j['event']=='push' and j['head_sha']==row['base_sha'])
    return 'UNKNOWN','baseline_logs_expired',"Candidate Jest failed to load @actions/http-client before executing tests. Both passing control jobs have expired logs, no step records and no check summary; affected busboy 2.1.1 also remained.",exact['url'],bad['url'],dict(parent_jobs=base,candidate=info)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--collect',action='store_true');args=parser.parse_args()
    results=[]
    for row in frozen_rows(SAMPLE,DIGEST):
        if not row['repo'].startswith('aws-actions/'):continue
        api=Archive(row['repo'],args.collect);idx=json.loads(artifact(row,'index.json').read_bytes())
        rank=int(row['rank'])
        outcome,gate,reason,b,c,more=positives(row,idx,api,CASES[rank]) if rank in CASES else unknowns(row,idx,api)
        detail=artifact(row,'aws-adjudication.json')
        json_file(detail,dict(rank=rank,repo=row['repo'],pr=row['pr'],decision=outcome,reason=reason,details=more))
        results.append(dict(rank=rank,repo=row['repo'],pr=row['pr'],outcome=outcome,gate=gate,reason=reason,
                            baseline_ci=b,candidate_ci=c,evidence=str(detail.relative_to(ROOT))))
    assert len(results)==14
    write_csv(OUT/'aws-outcomes.csv',FIELDS,results)
    from collections import Counter
    print(Counter(r['outcome'] for r in results))

if __name__=='__main__':main()
