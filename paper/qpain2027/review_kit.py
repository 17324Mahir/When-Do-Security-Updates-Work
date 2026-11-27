"""Assemble a small, label-blind download for the prespecified human review."""
import csv
import gzip
import io
import json
import re
import zipfile
from collections import defaultdict
from storage import HERE, WORK, Store, encoded, sha

def checked(store,name,digest):
    path=WORK/name
    data=path.read_bytes() if path.exists() else b''
    if sha(data)!=digest:data=store.read(name)
    assert sha(data)==digest,name
    return data

def pretty(value):
    return (json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode()

def run():
    store=Store()
    neutral=json.loads(gzip.decompress(store.read('ci-review-sources.json.gz')))
    form=store.read('ci-review-form.csv')
    ids=[int(r['case']) for r in csv.DictReader(io.StringIO(form.decode()))]
    assert ids==[r['case'] for r in neutral] and len(ids)==len(set(ids))
    cp=sorted(n for n in store.names if re.fullmatch(r'checkpoint-\d{6}\.json\.gz',n))[-1]
    state=json.loads(gzip.decompress(store.read(cp)))
    graph_shas={a['name']:a['sha256'] for a in state['assets']}
    ci=json.loads(store.read('ci-status.json'))
    check_shas={a['name']:a['sha256'] for a in ci['artifacts']}
    by_graph=defaultdict(list);by_ci=defaultdict(list)
    buf=io.BytesIO()
    def put(z,filename,data):
        info=zipfile.ZipInfo(filename,(2026,11,28,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
        z.writestr(info,data,compresslevel=5)
    with zipfile.ZipFile(buf,'w') as out:
        put(out,'review-instructions.md',(HERE/'REVIEW.md').read_bytes())
        put(out,'responses.csv',form)
        for c in neutral:
            folder=f"case-{c['case']:04}"
            by_graph[c['graph_bundle']].append((folder,c))
            by_ci[c['ci_file']].append((folder,c))
            put(out,folder+'/sources.json',pretty(c))
            text=f"# Case {c['case']}\n\n{c['pr']}\n\nPackage {c['package']} in component {c['component']}.\n\n"
            for role in ('parent','candidate'):
                ident=c['identity'][role]
                text+=f"- {role.title()} commit https://github.com/{c['repository']}/commit/{ident}\n"
            text+="\nThe source record lists the original inputs, fingerprints and advisory ranges. The CI record includes upstream check observations and log availability. The versions file lists the named package in each available lockfile.\n"
            put(out,folder+'/case.md',text.encode())
        for asset,entries in by_graph.items():
            with zipfile.ZipFile(io.BytesIO(checked(store,asset,graph_shas[asset]))) as graphs:
                for folder,c in entries:
                    versions={}
                    for name,digest in c['graph_hashes'].items():
                        data=graphs.read('graphs/'+digest+'.json');assert sha(data)==digest
                        put(out,folder+'/'+name+'.json',data)
                        if name.endswith('_lock'):
                            versions[name]=[{'location':slot,'version':entry.get('version')} for slot,entry in json.loads(data)['packages'].items()
                                             if slot and (entry.get('name') or slot.split('node_modules/')[-1])==c['package']]
                    put(out,folder+'/versions.json',pretty(versions))
        for asset,entries in by_ci.items():
            rows=json.loads(gzip.decompress(checked(store,asset,check_shas[asset])))['rows']
            records={r['pr_id']:r for r in rows}
            for folder,c in entries:
                row=records[state['cases'][c['case']-1]['id']]
                assert row['parent']['sha']==c['identity']['parent'] and row['candidate']['sha']==c['identity']['candidate']
                put(out,folder+'/ci.json',pretty(row))
    data=buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert z.testzip() is None
        assert all(f'case-{i:04}/ci.json' in z.namelist() for i in ids)
        assert len([n for n in z.namelist() if n.endswith('/versions.json')])==len(ids)
    store.put('review-kit-v1.zip',data)
    store.put('review-kit-receipt.json',pretty({'cases':len(ids),'bytes':len(data),'sha256':sha(data),'blank_initial_forms':True}),True)
    print('Prepared an independent review kit for',len(ids),'cases',flush=True)
if __name__=='__main__':
    run()
