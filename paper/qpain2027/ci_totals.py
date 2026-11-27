"""Post-collection check for jobs hidden by the per-suite presentation limits."""
import concurrent.futures
import csv
import datetime as dt
import gzip
import io
import json
from collections import Counter
from storage import Store, gh, pack, sha

def concrete(side):
    return bool(side.get('legacy_contexts') or any(s['runs'] for s in side.get('suites',[])))

def counts(item):
    number,role,repository,revision=item
    base=f'repos/{repository}/commits/{revision}/'
    sources={'check_runs':base+'check-runs?filter=all&per_page=1','commit_statuses':base+'status?per_page=1'}
    totals={}
    for key,api in sources.items():
        try:
            count=json.loads(gh(['api',api,'--jq','.total_count']))
            if type(count) is not int or count<0:raise RuntimeError('Missing count field')
            totals[key]=count
        except RuntimeError as e:
            if not any(code in str(e) for code in ('403','404','410','422','451')):raise
            totals[key]=None
    return {'case':number,'role':role,'repository':repository,'revision':revision,'counts':totals,
            'urls':{k:'https://api.github.com/'+v for k,v in sources.items()},
            'observed_utc':dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}

def pair(parent,candidate):
    if parent=='yes' and candidate=='yes':return 'both'
    if 'unknown' in (parent,candidate):return 'undetermined'
    if parent=='yes':return 'parent_only'
    if candidate=='yes':return 'candidate_only'
    return 'neither'

def run():
    store=Store()
    report=json.loads(store.read('ci-status.json'));rows=[]
    for file in report['artifacts']:
        raw=store.read(file['name']);assert sha(raw)==file['sha256']
        rows.extend(json.loads(gzip.decompress(raw))['rows'])
    pending=[(n,s,r['repository'],r[s]['sha']) for n,r in enumerate(rows,1) for s in ('parent','candidate')
             if r[s].get('listing_truncated') and not concrete(r[s])]
    receipt='ci-cap-audit-v1.json.gz'
    if receipt in store.names:
        aud=json.loads(gzip.decompress(store.read(receipt)))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as workers:aud=list(workers.map(counts,pending))
        store.put(receipt,pack(aud))
    assert [(r['case'],r['role'],r['repository'],r['revision']) for r in aud]==pending
    indexed={(r['case'],r['role']):r for r in aud}
    pre=Counter();post=Counter();recovered=Counter()
    buf=io.StringIO(newline='');w=csv.writer(buf)
    w.writerow(['case','repository','parent_sha','candidate_sha','parent_original','candidate_original','parent_after_cap_check','candidate_after_cap_check'])
    for n,r in enumerate(rows,1):
        before=[];after=[]
        for s in ('parent','candidate'):
            x=r[s]
            initial='yes' if concrete(x) else ('unknown' if 'unavailable' in x['availability'] else 'no')
            before.append(initial)
            if (n,s) in indexed:
                a=indexed[(n,s)]['counts'].values()
                answer='yes' if any(v is not None and v>0 for v in a) else ('unknown' if None in a else 'no')
                recovered[answer]+=1
            else:answer=initial
            after.append(answer)
        pre[pair(*before)]+=1;post[pair(*after)]+=1
        w.writerow([n,r['repository'],r['parent']['sha'],r['candidate']['sha'],*before,*after])
    csv_bytes=buf.getvalue().encode()
    store.put('ci-availability.csv',csv_bytes)
    result={'type':'post-collection sensitivity check','cases':len(rows),'capped_and_no_concrete_record_sides_queried':len(aud),
            'side_results_from_alternate_endpoints':dict(recovered),'concrete_job_or_status_pairs_before':dict(pre),'concrete_job_or_status_pairs_after':dict(post),
            'availability_csv_sha256':sha(csv_bytes),'meaning':'A positive side has at least one observed named check run or legacy status. Presence does not establish tests or their scope. The alternate totals are GitHub-reported totals at retrieval time.'}
    store.put('ci-availability-summary.json',json.dumps(result,indent=2).encode())
    print(json.dumps(result),flush=True)
if __name__=='__main__':
    run()
