"""Lock and verify the first 30 eligible PRs in the complete chronological prefix."""
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import tempfile

from collect_repositories import ROOT, utc_now, write_csv
OUT=ROOT/'data/followup'
SOURCES=('aws.csv','octokit-fastify.csv','npm-istanbul.csv')
COLUMNS='repo pr created_at decision reason package advisory base_sha candidate_sha lockfile advisory_cleared intent_url evidence'.split()

def read(path):
    with path.open(newline='') as f:
        return list(csv.DictReader(f))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    by_key={}
    for filename in SOURCES:
        for r in read(OUT/'eligibility'/filename):
            key=r['repo'].lower(),r['pr']
            if key in by_key: raise ValueError(f'Overlapping reviews for {key}')
            by_key[key]=r
    population=read(OUT/'discovery/prs.csv')
    order=lambda r:(r['created_at'],r['repo'].lower(),int(r['pr']))
    assert population==sorted(population,key=order)
    prefix=[]; selected=[]
    for p in population:
        key=p['repo'].lower(),p['pr']
        r=by_key[key]
        assert r['created_at']==p['created_at'] and r['decision'] in ('eligible','excluded')
        assert r['reason'] and (ROOT/r['evidence']).exists()
        projected={k:r[k] for k in COLUMNS}
        prefix.append(projected)
        if r['decision']=='eligible':
            assert r['package'] and r['advisory'] and r['base_sha']!=r['candidate_sha']
            assert len(r['base_sha'])==len(r['candidate_sha'])==40
            selected.append(dict(rank=len(selected)+1,**projected))
            if len(selected)==30:break
    sample=OUT/'sample.csv'; prefix_file=OUT/'screened_prefix.csv'
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        proposed=[Path(temp)/p.name for p in (sample,prefix_file)]
        write_csv(proposed[0],['rank']+COLUMNS,selected)
        write_csv(proposed[1],COLUMNS,prefix)
        new=[digest(p) for p in proposed]
        for dest,checksum in zip((sample,prefix_file),new):
            if dest.exists() and digest(dest)!=checksum:
                raise ValueError(f'Frozen evidence differs from reconstruction: {dest}')
        for dest,source in zip((sample,prefix_file),proposed):
            if not dest.exists(): source.rename(dest)
    receipt=OUT/'sample_receipt.json'
    contents=dict(protocol_sha256=digest(OUT/'protocol.json'),population_sha256=digest(OUT/'discovery/prs.csv'),
                  sample_sha256=new[0],screened_prefix_sha256=new[1],population=len(population),screened_prefix=len(prefix),eligible=len(selected),
                  last_opening=selected[-1]['created_at'] if selected else None)
    if receipt.exists():
        old=json.loads(receipt.read_bytes())
        assert {k:v for k,v in old.items() if k!='locked_at_utc'}==contents
    else:receipt.write_text(json.dumps(dict(locked_at_utc=utc_now(),**contents),indent=2)+'\n')
    print(contents)
    print(Counter(r['repo'].split('/')[0] for r in selected))

if __name__=='__main__':main()
