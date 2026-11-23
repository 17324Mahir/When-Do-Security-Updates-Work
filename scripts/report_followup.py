"""Join one primary outcome per prespecified PR and reconcile independent labels."""
from collections import Counter
import csv
import hashlib
import json

from collect_repositories import ROOT, write_csv, utc_now

OUT = ROOT/'data/followup'

def read(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))

def key(r): return r['repo'].casefold(),int(r['pr'])

def main():
    frozen=json.loads((OUT/'sample_receipt.json').read_bytes())
    sample=read(OUT/'sample.csv')
    assert hashlib.sha256((OUT/'sample.csv').read_bytes()).hexdigest()==frozen['sample_sha256']
    primary={}
    for file in ['aws-outcomes.csv','octokit-fastify-outcomes.csv','npm-outcomes.csv']:
        for row in read(OUT/'ci'/file):
            k=key(row)
            assert k not in primary and row['outcome'] in ['SUCCESS','FAILURE','UNKNOWN'] and row['reason']
            assert (ROOT/row['evidence']).exists(),row['evidence']
            primary[k]=row
    assert set(primary)=={key(r) for r in sample}
    earlier={key(r) for r in read(ROOT/'data/round3/verified_outcomes.csv')}
    rows=[]
    for s in sample:
        r=primary[key(s)]
        assert r['rank']==s['rank']
        if r['outcome']!='UNKNOWN':
            assert r['baseline_ci'] and r['candidate_ci'] and r['baseline_ci']!=r['candidate_ci']
        entry={k:s[k] for k in ('rank','repo','pr','created_at','base_sha','candidate_sha','package','advisory','lockfile','advisory_cleared')}
        entry.update(pr_url=f"https://github.com/{s['repo']}/pull/{s['pr']}",eligibility_evidence=s['evidence'],
                     previously_verified=str(key(s) in earlier).lower())
        entry.update({k:r[k] for k in ('outcome','gate','reason','baseline_ci','candidate_ci','evidence')})
        rows.append(entry)
    independent=read(OUT/'independent_review.csv')
    assert {int(r['rank']) for r in independent}==set(range(5,len(rows)+1,5)) and len(independent)==len(rows)//5
    comparisons=[]
    for i in independent:
        p=rows[int(i['rank'])-1]
        assert key(i)==key(p)
        comparisons.append(dict(rank=i['rank'],repo=i['repo'],pr=i['pr'],independent_outcome=i['outcome'],primary_outcome=p['outcome'],
             agree=str(i['outcome']==p['outcome']).lower()))
    resolutions=OUT/'review_resolutions.csv'
    review_adjustments = read(resolutions) if resolutions.exists() else []
    disagreements={c['rank'] for c in comparisons if c['agree']=='false'}
    assert disagreements=={a['rank'] for a in review_adjustments}
    for a in review_adjustments:
        row=rows[int(a['rank'])-1];assert a['reason'] and a['final_outcome'] in ('SUCCESS','FAILURE','UNKNOWN')
        if a['final_outcome']!=row['outcome']:
            for col in ('gate','reason','evidence','baseline_ci','candidate_ci'):row[col]=a[col]
            row['outcome']=a['final_outcome']
    write_csv(OUT/'outcomes.csv',list(rows[0]),rows)
    write_csv(OUT/'review_agreement.csv',list(comparisons[0]),comparisons)
    counts=Counter(r['outcome'] for r in rows)
    failures=[r for r in rows if r['outcome']=='FAILURE']
    tally=dict(frame_repositories=json.loads((OUT/'protocol.json').read_bytes())['repository_count'],openings=frozen['population'],
               screened=frozen['screened_prefix'],eligible=len(rows),repositories=len({r['repo'].lower() for r in rows}),
               successes=counts['SUCCESS'],failures=counts['FAILURE'],unknowns=counts['UNKNOWN'],
               verified=counts['SUCCESS']+counts['FAILURE'],failure_repos=sorted({r['repo'] for r in failures}),
               failure_owners=sorted({r['repo'].split('/')[0] for r in failures}),overlap_with_targeted=sum(r['previously_verified']=='true' for r in rows),
               sampled_double_reviews=len(comparisons),initial_agreements=sum(c['agree']=='true' for c in comparisons))
    (OUT/'counts.json').write_text(json.dumps(tally,indent=2)+'\n')
    print(tally)

if __name__=='__main__':main()
