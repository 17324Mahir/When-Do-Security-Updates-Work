"""Capture CI evidence for enrolled revisions. This collector never runs third-party code."""
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import re
import subprocess
import time
from collections import Counter
from urllib.parse import urlsplit, urlunsplit
from storage import HERE, PROTOCOL as P, Store, encoded, graphql, pack, sha

COMMIT = """oid tree{oid} checkSuites(first:5){totalCount nodes{app{slug} status conclusion
checkRuns(first:20){totalCount nodes{name detailsUrl status conclusion}}}} status{contexts{context state targetUrl}}"""
URL_JOB = re.compile(r'^/([^/]+/[^/]+)/actions/runs/(\d+)/job/(\d+)/?$')
JOB_SCORE = re.compile(r'\b(test|tests|jest|vitest|mocha|integration|build|unit|e2e|ci|npm|node)\b', re.I)
COMMAND = re.compile(r'(?:^|\s)(npm ci|npm install|npm test|npm run (?:build|test(?::[\w-]+)?)|pnpm (?:install|test|build)|yarn (?:install|test|build)|jest|vitest|mocha)(?![\w:-])',re.I)
TOTAL = re.compile(r'\b(\d{1,7})\s+(passed|failed|skipped|pending|todo|tests?)\b',re.I)
RAW_LIMIT = 32*1024*1024

def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')

def link(value):
    if not value:return ''
    try:
        u=urlsplit(value)
        if u.scheme!='https' or not u.hostname or u.username or u.password:return ''
        return urlunsplit((u.scheme,u.hostname,u.path,'',''))
    except ValueError:return ''

def clean(value):
    return re.sub(r'[\x00-\x1f\x7f]',' ',str(value or ''))[:180]

def describe(commit, wanted):
    if not commit or commit.get('oid')!=wanted:return {'sha':wanted,'availability':'commit_or_permissions_unavailable'}
    connection=commit.get('checkSuites');suites=[]
    for suite in (connection or {}).get('nodes') or []:
        if not suite:continue
        runs=suite.get('checkRuns') or {}
        jobs=[{'name':clean(r['name']),'status':r['status'],'conclusion':r['conclusion'],'url':link(r['detailsUrl'])} for r in runs.get('nodes') or [] if r]
        suites.append({'app':(suite.get('app') or {}).get('slug'),'status':suite['status'],'conclusion':suite['conclusion'],
                       'reported_runs':runs.get('totalCount'),'runs':jobs})
    contexts=[{'name':clean(c['context']),'state':c['state'],'url':link(c['targetUrl'])} for c in (commit['status'] or {}).get('contexts',[]) if c]
    truncated=connection is None or connection['totalCount']>len(suites) or any(s['reported_runs'] is None or s['reported_runs']>len(s['runs']) for s in suites)
    availability='observed' if suites or contexts else ('listing_unavailable' if connection is None else 'no_records_returned')
    return {'sha':wanted,'tree':commit['tree']['oid'],'availability':availability,'suite_count':(connection or {}).get('totalCount'),
            'listing_truncated':truncated,'suites':suites,'legacy_contexts':contexts}

def inventory(batch):
    query=[]; fields=[];variables={}
    for i,c in enumerate(batch):
        owner,name=c['repo'].split('/')
        query.extend([f'$o{i}:String!',f'$n{i}:String!',f'$p{i}:GitObjectID!',f'$c{i}:GitObjectID!'])
        variables.update({f'o{i}':owner,f'n{i}':name,f'p{i}':c['identity']['parent'],f'c{i}':c['identity']['candidate']})
        fields.append(f'r{i}:repository(owner:$o{i},name:$n{i})'+'{'+
                      ' '.join(f'{role}:object(oid:${short}{i})'+'{... on Commit{'+COMMIT+'}}' for role,short in [('parent','p'),('candidate','c')])+'}')
    try:
        results=graphql('query('+','.join(query)+'){'+''.join(fields)+'}',variables)
    except RuntimeError as err:
        if len(batch)>1:
            split=len(batch)//2
            return inventory(batch[:split])+inventory(batch[split:])
        if not any(x in str(err).lower() for x in ('could not resolve','not accessible','not found','forbidden')):raise
        results={}
    observed=utc();rows=[]
    for i,c in enumerate(batch):
        repo=results.get(f'r{i}') or {}
        rows.append({'rank':c['rank'],'pr_id':c['id'],'repository':c['repo'],'observed_utc':observed,
                     **{role:describe(repo.get(role),c['identity'][role]) for role in ('parent','candidate')}})
    return rows

def actions_jobs(side,repo):
    candidates={}
    for suite in side.get('suites',[]):
        for job in suite['runs']:
            url=link(job['url']);p=urlsplit(url)
            m=URL_JOB.fullmatch(p.path)
            if p.hostname!='github.com' or not m or m[1].lower()!=repo.lower() or not JOB_SCORE.search(job['name']):continue
            title=job['name'].lower()
            score=(0 if re.search(r'test|jest|vitest|mocha|integration|e2e',title) else 1 if 'build' in title else 2)
            candidates[m[3]]=(score,title,int(m[3]),url)
    return [(r[2],r[3]) for r in sorted(candidates.values())[:2]]

def log_signals(repo,job,url,revision):
    for attempt in range(3):
        result=read_log(repo,job,url,revision)
        if result['availability']!='request_error':return result
        if attempt<2:time.sleep(3*(attempt+1))
    return {**result,'availability':'request_failed_after_retries','attempts':3}

def read_log(repo,job,url,revision):
    # Stream to memory one line at a time. Retain only predefined counters and command categories.
    endpoint=f'repos/{repo}/actions/jobs/{job}/logs'
    meta={'url':url,'job_id':job,'revision_requested':revision,'observed_utc':utc()}
    digest=hashlib.sha256();size=0;cmds=Counter();totals=set();mentions=False
    with subprocess.Popen(['gh','api','--allow-escape-sequences',endpoint],stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
        while True:
            b=proc.stdout.readline(256*1024)
            if not b:break
            size+=len(b)
            if size>RAW_LIMIT:
                proc.kill();proc.communicate()
                return {**meta,'availability':'exceeds_capture_limit','limit_bytes':RAW_LIMIT}
            digest.update(b)
            row=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',b.decode(errors='replace'))
            mentions=mentions or revision in row
            for m in COMMAND.finditer(row):cmds[m[1].lower()]+=1
            for m in TOTAL.finditer(row):
                if len(totals)<200:totals.add((int(m[1]),m[2].lower()))
        error=proc.stderr.read().decode(errors='replace');rc=proc.wait()
    if rc:
        code=re.search(r'HTTP (\d{3})',error);status=code[1] if code else None
        if status in ('400','401','403','404','410','422','451') and 'rate limit' not in error.lower():
            return {**meta,'availability':'inaccessible_at_capture','http':int(status)}
        return {**meta,'availability':'request_error','http':int(status) if status else None}
    return {**meta,'availability':'captured' if size else 'empty_response','sha256':digest.hexdigest(),'bytes':size,
            'requested_sha_mentioned':mentions,'command_mentions':dict(cmds),'reported_count_mentions':sorted(totals)}

def review_form(store,selected):
    fields=['case','repository','pr_url','package','component','parent_sha','candidate_sha','evidence_file','parent_install','candidate_install',
            'applicable_build','baseline_tests_preserved','component_exercised','target_package_exercised','scoped_clearance','integration','combined_verdict','limitation','citations']
    buf=io.StringIO(newline='');w=csv.DictWriter(buf,fieldnames=fields);w.writeheader()
    for case,c,asset in selected:
        w.writerow(dict(case=case,repository=c['repo'],pr_url=c['url'],package=c['package'],component=c['component'],
                        parent_sha=c['identity']['parent'],candidate_sha=c['identity']['candidate'],evidence_file=asset))
    store.put('ci-review-form.csv',buf.getvalue().encode(),True)
    sources=[{'case':case,'repository':c['repo'],'pr':c['url'],'package':c['package'],'component':c['component'],
              'identity':c['identity'],'source_files':c['sources'],'graph_bundle':c['asset'],'graph_hashes':c['archives'],
              'advisory_sources':[{'id':t['advisory'],'blob':t['range_blob'],'published':t['published'],'ranges':t['ranges']} for t in c['targets']],
              'ci_file':asset} for case,c,asset in selected]
    store.put('ci-review-sources.json.gz',pack(sources),True)

def run():
    store=Store();plan=(HERE/'ci-plan.json').read_bytes();store.put('ci-plan-v1.json',plan)
    checkpoints=sorted(k for k in store.names if re.fullmatch(r'checkpoint-\d{6}\.json\.gz',k))
    if not checkpoints:raise RuntimeError('Screening has no checkpoint')
    state=json.loads(gzip.decompress(store.read(checkpoints[-1])));cases=state['cases']
    if len(cases)!=P['target_cases'] and len(state['screening'])!=state['frame_size']:
        raise RuntimeError('Freeze enrollment before inventorying checks')
    count=Counter();deep=Counter();selected=[];source_state=sha(encoded([[c['rank'],c['id']] for c in cases]));hashes=[]
    for start in range(0,len(cases),35):
        part=cases[start:start+35];asset=f'ci-{start+1:04}-{start+len(part):04}.json.gz'
        if asset in store.names:
            raw=store.read(asset);docs=json.loads(gzip.decompress(raw))
            assert docs['case_order_sha256']==source_state and docs['plan_sha256']==sha(plan)
        else:
            rows=[]
            for sub in range(0,len(part),5):rows.extend(inventory(part[sub:sub+5]))
            for i,(c,r) in enumerate(zip(part,rows),start+1):
                if i%10:continue
                r['logs']={side:[log_signals(c['repo'],job,url,c['identity'][side]) for job,url in actions_jobs(r[side],c['repo'])]
                           for side in ('parent','candidate')}
            docs={'case_order_sha256':source_state,'plan_sha256':sha(plan),'rows':rows}
            raw=pack(docs);store.put(asset,raw)
        hashes.append({'name':asset,'sha256':sha(raw)})
        assert len(part)==len(docs['rows'])
        for i,(c,r) in enumerate(zip(part,docs['rows']),start+1):
            assert r['pr_id']==c['id']
            for side in ('parent','candidate'):count[(side,r[side]['availability'])]+=1
            count[('pair','records_on_both' if all(r[x]['availability']=='observed' for x in ('parent','candidate')) else 'other')]+=1
            if i%10==0:
                selected.append((i,c,asset))
                for side,jobs in r['logs'].items():
                    if not jobs:deep[(side,'no_matching_actions_job')]+=1
                    for job in jobs:deep[(side,job['availability'])]+=1
        print('CI inventory persisted through case',start+len(part),flush=True)
    def flat(counter):return {side:{v:n for (s,v),n in counter.items() if s==side} for side in sorted({s for s,_ in counter})}
    report={'enrolled':len(cases),'inventory':flat(count),'deep_sample':len(selected),'deep_capture_units':'jobs; no_matching_actions_job counts sides',
            'deep_capture':flat(deep),'human_integration_ratings_completed':0,'artifacts':hashes,'observed_through_utc':utc()}
    review_form(store,selected)
    store.put('ci-status.json',json.dumps(report,indent=2).encode(),True)
    print(json.dumps({k:v for k,v in report.items() if k!='artifacts'}),flush=True)

if __name__=='__main__':
    run()
