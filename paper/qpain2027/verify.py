"""Check the released screen, evidence bundles, and CI rows before making paper tables."""
import csv
import gzip
import io
import json
import re
import zipfile
from collections import Counter, defaultdict
from storage import HERE, PROTOCOL as P, Store, encoded, pack, sha
from screen import now, raw as fetch_source, verdict

def load_gzip(store,name):
    return json.loads(gzip.decompress(store.read(name)))

def table(counter):
    return dict(sorted(counter.items(),key=lambda pair:(-pair[1],pair[0])))

def run():
    store=Store()
    cp=sorted(k for k in store.names if re.fullmatch(r'checkpoint-\d{6}\.json\.gz',k))[-1]
    state=load_gzip(store,cp); cases=state['cases']; decisions=state['screening']
    frozen=store.read('frame-v1.json.gz');frame=json.loads(gzip.decompress(frozen))
    assert frame['protocol_sha256']==sha((HERE/'protocol.json').read_bytes()) and sha(frozen)==state['frame_sha256']
    assert frame['ordered_candidates']==sorted(frame['ordered_candidates'],key=lambda r:(sha((P['seed']+'|'+r['id']).encode()),r['id']))
    assert [r[0] for r in decisions]==list(range(1,len(decisions)+1))
    assert [r[0] for r in decisions if r[1]=='eligible']==[c['rank'] for c in cases]
    for key in ['id','owner_id','repo_id','tree_transition','lock_transition']:
        assert len({c[key] for c in cases})==len(cases),key
    assert len(cases)==P['target_cases'] or len(decisions)==state['frame_size']
    csv_rows=list(csv.DictReader(io.StringIO(store.read('cases.csv').decode())))
    status=json.loads(store.read('status.json'))
    assert len(csv_rows)==status['eligible_owner_separated_cases']==len(cases)
    packages=Counter();counts=Counter();months=Counter();target_ids=Counter();by_pkg=defaultdict(Counter)
    bundle_cases=defaultdict(list)
    for i,(c,row) in enumerate(zip(cases,csv_rows),1):
        source=frame['ordered_candidates'][c['rank']-1]
        assert (c['id'],c['repo_id'],c['owner_id'])==(source['id'],source['repo_id'],source['owner_id'])
        assert c['opened'][:10]>=P['frame_start_utc'] and c['opened'][:10]<=P['frame_end_inclusive_utc']
        assert c['repo'].split('/')[0].lower() not in P['excluded_pilot_owners']
        assert row['case']==str(i) and row['pr_url']==c['url'] and row['scoped_clearance']==c['clearance']
        assert row['parent_sha']==c['identity']['parent'] and row['candidate_sha']==c['identity']['candidate']
        assert c['identity']['parent']!=c['identity']['candidate'] and c['targets']
        for t in c['targets']:
            assert t['published']<=c['identity']['committed_at']
            assert any(x['affected'] is True and x['chain'] for x in t['parent_copies'])
            if t['clearance']!='unresolved':assert verdict([x['affected'] for x in t['candidate_copies']])==t['clearance']
        assert c['clearance']==verdict([{'residual':True,'cleared':False,'unresolved':None}[t['clearance']] for t in c['targets']])
        packages[c['package']]+=1;counts[c['clearance']]+=1;by_pkg[c['package']][c['clearance']]+=1;months[c['opened'][:7]]+=1
        target_ids.update({t['advisory'] for t in c['targets']});bundle_cases[c['asset']].append(c)
    n_docs=0; archive_bytes=0
    for asset in state['assets']:
        data=store.read(asset['name'])
        assert sha(data)==asset['sha256'] and len(data)==asset['bytes']
        archive_bytes+=len(data)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            members=set(z.namelist());expected={digest for c in bundle_cases[asset['name']] for digest in c['archives'].values()}
            assert members=={'graphs/'+h+'.json' for h in expected}
            for h in expected:
                assert sha(z.read('graphs/'+h+'.json'))==h
        n_docs+=len(expected)
    ci=json.loads(store.read('ci-status.json')); assert ci['enrolled']==len(cases)
    ci_ids=[]
    for item in ci['artifacts']:
        data=store.read(item['name']);assert sha(data)==item['sha256']
        rows=json.loads(gzip.decompress(data))['rows']
        for r in rows:
            c=cases[len(ci_ids)]; ci_ids.append(r['pr_id'])
            for role in ('parent','candidate'): assert r[role]['sha']==c['identity'][role]
            assert ('logs' in r)==(len(ci_ids)%10==0)
    assert ci_ids==[c['id'] for c in cases]
    with io.StringIO(store.read('ci-review-form.csv').decode()) as f:
        forms=list(csv.DictReader(f))
    assert [int(v['case']) for v in forms]==list(range(10,len(cases)+1,10))
    assert all(not any(v[k] for k in ['integration','target_package_exercised','limitation','citations']) for v in forms)
    neutral=load_gzip(store,'ci-review-sources.json.gz')
    assert [r['case'] for r in neutral]==[int(r['case']) for r in forms]
    def keys(value):
        if isinstance(value,dict):
            for k,v in value.items():
                yield k
                yield from keys(v)
        elif isinstance(value,list):
            for v in value:yield from keys(v)
    assert not {'clearance','integration','combined_verdict','parent_copies','candidate_copies'}.intersection(keys(neutral))
    report={'verified_utc':now(),'status':'passed','checkpoint':cp,'eligible':len(cases),'screened':len(decisions),'frame':state['frame_size'],
            'unique_owner_ids':len({c['owner_id'] for c in cases}),'unique_repository_ids':len({c['repo_id'] for c in cases}),
            'scope_clearance':table(counts),'cases_by_package':table(packages),'clearance_by_package':dict(by_pkg),'opening_months':table(months),
            'matched_advisory_case_counts_nonexclusive':table(target_ids),'ci':ci['inventory'],'independent_review_forms':len(forms),
            'evidence_bundles':len(state['assets']),'compressed_graph_bytes':archive_bytes,'content_verified_graphs_across_bundles':n_docs,
            'frame_sha256':sha(frozen),'case_index_sha256':sha(store.read('cases.csv')),'ci_assets_verified':len(ci['artifacts'])}
    if cases:
        top_package=sorted(packages,key=lambda x:(-packages[x],x))[0]
        top_advisory=sorted(target_ids,key=lambda x:(-target_ids[x],x))[0]
        removed=[('omit_most_frequent_package',top_package,[c for c in cases if c['package']!=top_package]),
                 ('omit_most_frequent_advisory',top_advisory,[c for c in cases if all(a['advisory']!=top_advisory for a in c['targets'])])]
        sensitivity={}
        for label,omitted,subset in removed:
            cleared=sum(c['clearance']=='cleared' for c in subset)
            sensitivity[label]={'omitted':omitted,'remaining':len(subset),'cleared':cleared,
                                'clearance_change_percentage_points':round(100*(cleared/len(subset)-counts['cleared']/len(cases)),3) if subset else None}
        report['concentration_sensitivity']=sensitivity
        transitions=Counter()
        for c in cases:
            def versions(field):
                return tuple(sorted({str(x.get('version')) for t in c['targets'] for x in t[field]}))
            transitions[(c['package'],versions('parent_copies'),versions('candidate_copies'))]+=1
        report['distinct_package_version_transitions']=len(transitions)
        report['largest_shared_package_version_transition']={'cases':max(transitions.values()),'transition':transitions.most_common(1)[0][0]}
    source_checks=Counter()
    for c in cases[99::100]:
        for role in ('parent','candidate'):
            ref=c['sources'][role+'_lock']
            if ref.get('http')!=200:
                source_checks['originally_unavailable']+=1;continue
            lock,receipt=fetch_source(c['repo'],c['identity'][role],c['lockfile'])
            if lock is None:
                source_checks['no_longer_available']+=1;continue
            assert receipt.get('sha256')==ref['sha256']
            if role+'_lock' in c['archives']:
                actual=sorted((slot,str(entry.get('version'))) for slot,entry in lock['packages'].items()
                              if slot and (entry.get('name') or slot.split('node_modules/')[-1])==c['package'])
                for a in c['targets']:
                    expected=sorted((x['path'],str(x['version'])) for x in a[role+'_copies'])
                    assert expected==actual
            source_checks['hash_and_available_installations_checked']+=1
    report['upstream_spot_check_every_100th_case']=dict(source_checks)
    store.put('validation.json',json.dumps(report,indent=2).encode(),True)
    print('Verified screening, all graph hashes, paired CI inventories and review forms for',len(cases),'cases.',flush=True)
if __name__=='__main__':
    run()
