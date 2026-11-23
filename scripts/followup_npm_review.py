"""Inspect original npm and Istanbul proposals and linked issue descriptions before CI."""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
import re

from collect_repositories import ROOT, write_csv
from followup_eligibility import api

OUT=ROOT/'data/followup/eligibility/npm-review'
INVENTORY=ROOT/'data/followup/discovery/prs.jsonl.gz'
OWNERS={'npm','istanbuljs'}

def inventory():
    with gzip.open(INVENTORY,'rt') as f:
        return [r for r in map(json.loads,f) if r['repo'].split('/')[0] in OWNERS]

def issue(repo,num,offline):
    return api(f'repos/{repo}/issues/{num}',offline,lambda d:{k:d.get(k) for k in ('number','body','title','html_url','created_at')})

def commits(row,offline):
    repo=row['repo']; num=row['pr']
    route=f'repos/{repo}/pulls/{num}/commits?per_page=100'
    return api(route,offline,lambda stack:[dict(sha=c['sha'],date=c['commit']['committer']['date'],
               parents=[p['sha'] for p in c['parents']], subject=c['commit']['message'].splitlines()[0]) for c in stack])

def metadata(row,offline):
    linked=set()
    for num in re.findall(r'(?:/issues/|(?:fixes|closes|addresses)\s*:?\s*#)(\d+)',row['body'],re.I):
        if len(linked)<8: linked.add(int(num))
    # Ignore long third-party release notes when identifying human rationale.
    bot=row['author'].lower() in ('dependabot','dependabot[bot]')
    near=not bot and ('package-lock.json' in row['lock_paths'] or re.search('security|vulnerab|bump.*floor',row['title'],re.I))
    details=[issue(row['repo'],n,offline) for n in sorted(linked)] if near else []
    stack=commits(row,offline) if near else []
    return dict(repo=row['repo'],pr=row['pr'],linked=details,stack=stack)

def project_candidates(args):
    rows=inventory()
    with ThreadPoolExecutor(max_workers=4) as workers:
        results=list(workers.map(lambda r:metadata(r,args.offline),rows))
    (OUT/'contexts.json.gz').write_bytes(gzip.compress(json.dumps(results,sort_keys=True).encode(),mtime=0))
    print(len(results),'status-blind source contexts')

def adjudicate():
    """Adjudicate the chronological prefix for these two owners from archived sources."""
    from followup_eligibility import lockdata, range_matches
    targets = {
      10076:['brace-expansion','ip-address','undici'],
      10079:['brace-expansion','ip-address','postcss-selector-parser'],
      10080:['brace-expansion','ip-address','undici'],
      10088:['brace-expansion','ip-address','postcss-selector-parser','undici','http-cache-semantics'],
      10089:['brace-expansion','ip-address','postcss-selector-parser','undici','http-cache-semantics'],
    }
    # This complete partition extends beyond the thirtieth eligible opening for a coverage check.
    rows=[r for r in inventory() if r['created_at'] < '2026-10-13']
    judgments=[]
    for r in rows:
        repo,num=r['repo'],r['pr']
        files=[p for p in r['files'] if p.rsplit('/',1)[-1] in ('package-lock.json','npm-shrinkwrap.json','package.json')]
        case=dict(repo=repo,pr=num,created_at=r['created_at'],decision='excluded',reason='No transitive npm security remediation in proposal or changed paths',
                  package='',advisory='',base_sha='',candidate_sha='',lockfile='',intent_url=r['pr_url'],
                  evidence='data/followup/discovery/prs.jsonl.gz',advisory_cleared='')
        if repo=='npm/cli' and num in targets:
            review_path=ROOT/f'data/followup/eligibility/reviews/npm--cli/{num}.json'
            rev=json.loads(review_path.read_bytes())
            lock=rev['lockfiles'][0]
            assert lock['graph_status']=='resolved'
            sb=rev['base_sha'];sc=rev['candidate_sha']
            docs=[lockdata(repo,sha,'package-lock.json',True)['file']['packages'] for sha in [sb,sc]]
            # Only these three proposals expressly target bundled production dependencies.
            # The others also call out nested dev installations, so inspect the full lockfile.
            production=num in (10079,10088,10089)
            detail=[]
            for pkg in targets[num]:
                candidates=lock['targets'].get(pkg)
                ids=range_matches(pkg, docs[0]['node_modules/'+pkg]['version'],r['created_at'])
                if not ids:
                    detail.append(dict(package=pkg, advisory=None, note='No published match in pinned database at opening',
                         before=docs[0]['node_modules/'+pkg]['version'],after=docs[1]['node_modules/'+pkg]['version']))
                    continue
                assert candidates and any(x['slot']=='node_modules/'+pkg for x in candidates['before'])
                for advisory in ids:
                    remains={slot:doc['version'] for slot,doc in docs[1].items() if slot.endswith('/node_modules/'+pkg) or slot=='node_modules/'+pkg
                             if not (production and doc.get('dev',False)) and advisory in range_matches(pkg,doc['version'],r['created_at'])}
                    detail.append(dict(package=pkg,advisory=advisory, path=next(x['path'] for x in candidates['before'] if x['slot']=='node_modules/'+pkg),
                                before=docs[0]['node_modules/'+pkg]['version'],after=docs[1]['node_modules/'+pkg]['version'],remaining=remains))
            evidence=OUT/f'{num}-targets.json'
            evidence.write_text(json.dumps(dict(repo=repo,pr=num,base_sha=sb,candidate_sha=sc, scope='production' if production else 'production and development',
                    advisory_match_date=r['created_at'], lock_review=str(review_path.relative_to(ROOT)),targets=detail),indent=2)+'\n')
            cleared='false' if any(d.get('remaining') for d in detail) else 'unknown' if any(not d.get('advisory') for d in detail) else 'true'
            # A PR can cite the CVE before GHSA publication. Preserve uncertainty for the compound clearance.
            case.update(decision='eligible',reason='Documented security update to bundled transitive dependencies; reviewed original submitted stack.',
                package='|'.join(d for d in targets[num] if any(i['package']==d and i.get('advisory') for i in detail)),
                advisory='|'.join(sorted({d['advisory'] for d in detail if d.get('advisory')})),
                base_sha=sb,candidate_sha=sc,lockfile='package-lock.json',advisory_cleared=cleared,evidence=str(evidence.relative_to(ROOT)))
        elif repo=='istanbuljs/test-exclude' and num==77:
            path=ROOT/'data/followup/eligibility/reviews/istanbuljs--test-exclude/77.json'
            rev=json.loads(path.read_bytes())['lockfiles'][0]
            target=rev['targets']['minimatch']
            assert rev['baseline_direct']['minimatch']=='10.2.2' and all(target['after'].get(x['slot'])==x['version'] for x in target['before'])
            case.update(reason='Security proposal raises its direct minimatch floor; every previously affected indirect minimatch slot kept its version. Other transitives changed incidentally.',evidence=str(path.relative_to(ROOT)))
        elif repo=='npm/cli' and num==10060:
            case['reason']='Automated release and changelog PR. Its own opening change publishes the project version; distinct security updates have their own proposals.'
        elif repo=='npm/hosted-git-info' and num==343:
            case['reason']='Proposal removes lru-cache to reduce installation size; no documented security remediation.'
        elif r['author']=='dependabot' and '/npm_' in r['branch']:
            path=ROOT/f'data/followup/eligibility/reviews/{repo.replace("/","--")}/{num}.json'
            rev=json.loads(path.read_bytes())
            missing=all(l.get('reason')=='no baseline npm lockfile' for l in rev['lockfiles'])
            assert missing or all(j['definition']['security-updates-only'] is False for j in rev['bot_jobs'])
            case.update(reason='No baseline npm lockfile at the updated manifest' if missing else 'Scheduled version-update job with no documented security remediation.',evidence=str(path.relative_to(ROOT)))
        elif files:
            case['reason']='Reviewed the manifest or lockfile change and proposal. It concerns project functionality or release metadata with no documented transitive remediation.'
        judgments.append(case)
    write_csv(OUT.parent/'npm-istanbul.csv',list(judgments[0]),judgments)
    print(len(judgments),'reviewed;',sum(r['decision']=='eligible' for r in judgments),'eligible')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('stage',choices=['context','verify'])
    cli.add_argument('--offline',action='store_true')
    args=cli.parse_args()
    if args.stage=='context': project_candidates(args)
    else: adjudicate()
