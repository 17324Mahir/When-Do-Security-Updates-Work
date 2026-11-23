"""Adjudicate eleven frozen Octokit/Fastify first attempts from archived upstream evidence."""
import base64
import json
import re
from pathlib import Path
from urllib.parse import quote

from collect_repositories import ROOT, write_csv
from followup_ci import Archive, OUT, ANSI, STAMP, artifact, fetch_console, frozen_rows, json_file

SAMPLE = ROOT / 'data/followup/sample.csv'
DIGEST = '6920b76f6dd7f8e5ecbabd51cf1d075f50df03376c7fd51b4869f10eb15c5e80'
COLS = 'rank repo pr outcome gate reason baseline_ci candidate_ci evidence'.split()
DOCS = {644,646,649,650}


def scope(api,r):
    diff = api.json(f"compare/{r['base_sha']}...{r['candidate_sha']}?per_page=100")
    assert diff['merge_base_commit']['sha']==r['base_sha']
    assert [f['filename'] for f in diff['files']]==[r['lockfile']]
    scripts = {}
    for arm,k in [('baseline','base_sha'),('candidate','candidate_sha')]:
        dirs={str(Path(r['lockfile']).parent),'.'}
        scripts[arm]={}
        for directory in dirs:
            path = str(Path(directory)/'package.json')
            src=api.json('contents/'+quote(path,safe='/')+'?ref='+r[k])
            scripts[arm][path]=json.loads(base64.b64decode(src['content']))['scripts']
    assert scripts['baseline']==scripts['candidate']
    return scripts['candidate']


def lane(api,arm,job_id,terms,steps):
    j=next(v for v in arm['jobs'] if v['id']==job_id)
    assert j['conclusion']=='success' and all([s,'success'] in j['steps'] for s in steps)
    info=fetch_console(api,j,arm['tree'])
    assert info.get('tree_match') and len(info['checkout'])==1
    raw=api.get(f'actions/jobs/{job_id}/logs')[1]
    lines=[STAMP.sub('',ANSI.sub('',l)).strip() for l in raw.decode('utf-8-sig').splitlines()]
    for term in terms:
        assert any(term in l for l in lines),f'Missing {term!r} in {job_id}'
    return dict(job=j['id'],url=j['url'],name=j['name'],workflow_id=j['workflow_id'],labels=j['labels'],
                checkout=info['checkout'][0], environment=info['environment'], observed=terms,
                payloads=sorted(re.findall(r"✅ Payload '([^']+)' matches schema",'\n'.join(lines))))


def matched(api,idx,entries):
    pairs=[]
    for b,c,terms,steps in entries:
        good=lane(api,idx['baseline'],b,terms,steps)
        after=lane(api,idx['candidate'],c,terms,steps)
        for field in ('name','workflow_id','labels','payloads'):
            assert good[field]==after[field]
        for arm in (good,after):
            arm['schema_examples_checked']=len(arm.pop('payloads'))
        pairs.append({'baseline':good,'candidate':after})
    return pairs


def review(r):
    api=Archive(r['repo'],False)
    idx=json.loads(artifact(r,'index.json').read_bytes())
    pkg=scope(api,r)
    assert r['advisory_cleared']=='true'
    name=r['repo']
    no=int(r['pr'])
    outcome,gate='UNKNOWN','build_not_observed'
    pairs=[]
    controls=[]
    changes=[]
    phase={}
    if name=='octokit/webhooks':
        j=110453314521 if no==1052 else 111257799318
        terms=['##[group]Run npm ci','##[group]Run npm test','> npm run build && npm run build:schema && npm run validate -- --continue-on-error && tsx test.mts',
               "Payload 'workflow_run/requested.payload.json' matches schema"]
        pairs=matched(api,idx,[(97958924038,j,terms,['Run npm ci','Run npm test'])])
        assert all(v['schema_examples_checked']==273 for v in pairs[0].values())
        assert 'tsx test.mts' in pkg['package.json']['test']
        reason='Same Ubuntu 24.04 and Node 24 workflow installed the root lock, built the webhooks definitions and schemas, checked the same 273 named payloads and completed test.mts. Node and npm minor releases differed.'
        if no==1053:
            for ids,needle in [((97958932400,111501752656),"could not read Username for 'https://github.com'"),
                               ((97958924607,111501752680),'EINVALIDGHTOKEN Invalid GitHub token.')]:
                for job_id in ids:
                    status,raw=api.get(f'actions/jobs/{job_id}/logs')
                    assert status==200 and needle in ANSI.sub('',raw.decode('utf-8-sig'))
            reason+=' Separate release and repository-lint jobs repeated the parent’s GitHub authentication failures.'
    elif name=='octokit/types.ts':
        terms=['##[group]Run npm ci','##[group]Run npm run build','node scripts/build.mjs && tsc -p tsconfig.json',
               '##[group]Run npm test','tsc --generateTrace ./traces --project tsconfig.test.json']
        pairs=matched(api,idx,[(99124990732,111156414585,terms,['Run npm ci','Run npm run build','Run npm test'])])
        reason='Same Ubuntu 24.04 and Node 24 workflow installed and built this type-definition package and completed its unchanged TypeScript test project. Node and npm minor releases differed.'
    elif name=='octokit/request.js':
        entries=[(111500830644,111501057050,['##[group]Run npm ci','vitest run --coverage','Tests  100 passed | 2 skipped (102)'],
                  ['Install','Test']),
                 (111500891869,111501113472,['##[group]Run npm ci','##[group]Run npm run build','node scripts/build.mjs && tsc -p tsconfig.json'],
                  ['Run npm ci','Run npm run build'])]
        pairs=matched(api,idx,entries)
        reason='Same Ubuntu lanes passed 100 Vitest tests with two unchanged skips under Node 20.20.2 and the package build under Node 24.21.0.'
    elif name=='fastify/fastify-nextjs':
        entries=[(112179960136,113894821600,['##[group]Run npm i --ignore-scripts','> cross-env NODE_ENV=production next build',
                  'Compiled successfully','# tests 25','# pass 25','# fail 0','Assertions: 1 passed, 1 total'],
                  ['Install dependencies','Run tests'])]
        pairs=matched(api,idx,entries)
        reason='The Next 13 Ubuntu lane kept the submitted dependency range, ran its npm install, compiled the production Next.js app, and passed 25 tests plus the type assertion on Node 22.23.3/npm 10.9.9. The project used npm i --ignore-scripts.'
    elif name=='octokit/core.js':
        assert pkg['package.json']['build'] and not any(
            'npm run build' in step[0] for j in idx['candidate']['jobs'] for step in j['steps'])
        terms=['##[group]Run npm ci','Tests  63 passed (63)']
        ph=matched(api,idx,[(111501461886,111501676961,terms,['Run npm ci','Run npm test --ignore-scripts'])])[0]
        controls=[ph['baseline']['url']];changes=[ph['candidate']['url']];phase=ph
        reason='All 63 Vitest tests passed in the exact-tree comparison. CI also ran a no-emit type check. The candidate has an applicable separate package build, and its upstream jobs did not demonstrate that build.'
    elif name=='octokit/rest.js':
        sources=json.loads(artifact(r,'primary-lanes.json').read_bytes())
        if no in DOCS:
            assert pkg['docs/package.json']['build']=='gatsby build' and r['lockfile']=='docs/package-lock.json'
            assert not any('docs' in step[0].lower() for j in idx['candidate']['jobs'] for step in j['steps'])
            doc=next(j for j in idx['baseline']['jobs'] if j['name']=='update_docs')
            controls=[doc['url']];changes=[sources['test_matrix (20)']['candidate']['url']]
            gate='changed_docs_package_unexercised'
            reason='The changed lock belongs to the standalone docs/Gatsby project. The upstream candidate jobs installed and tested the root package. No job demonstrated installation and build of the changed docs package.'
            if no in (649,650):
                assert ['Run npm run build --prefix ./docs -- --prefix-paths','success'] in doc['steps']
                reason+=' The parent built the docs before a later deployment error.'
        else:
            assert no==645 and r['lockfile']=='package-lock.json'
            relevant=[j for j in idx['baseline']['jobs'] if j['name'] in {'test','test_matrix (20)'}]
            assert relevant and all(api.get(f"actions/jobs/{j['id']}/logs")[0]==410 for j in relevant)
            controls=[j['url'] for j in relevant if j['event']=='push']
            changes=[sources['test_matrix (20)']['candidate']['url']]
            gate='parent_console_expired'
            reason='Candidate tests passed. The parent push and its corresponding previous PR test consoles returned HTTP 410. The root package also declares a standalone build. A complete matched comparison could not be verified.'
    else:raise ValueError(name)
    if pairs:
        outcome,gate='SUCCESS','install_build_test'
        controls=[p['baseline']['url'] for p in pairs];changes=[p['candidate']['url'] for p in pairs]
    report=dict(rank=int(r['rank']),repo=name,pr=no,base_sha=r['base_sha'],candidate_sha=r['candidate_sha'],package=r['package'],
            advisory=r['advisory'],clearance_review=r['evidence'],changed_file=r['lockfile'],outcome=outcome,gate=gate,
            reason=reason,verified_lanes=pairs,partial_evidence=phase,baseline_ci=controls,candidate_ci=changes)
    path=artifact(r,'primary-review.json')
    json_file(path,report)
    return dict(r,outcome=outcome,gate=gate,reason=reason,baseline_ci='|'.join(controls),candidate_ci='|'.join(changes),evidence=str(path.relative_to(ROOT)))


if __name__=='__main__':
    sample=[r for r in frozen_rows(SAMPLE,DIGEST) if r['repo'].split('/')[0] in {'octokit','fastify'}]
    rows=[review(r) for r in sample]
    write_csv(OUT/'octokit-fastify-outcomes.csv',COLS,rows)
    print([(r['rank'],r['outcome'],r['gate']) for r in rows])
