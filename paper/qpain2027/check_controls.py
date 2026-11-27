"""Run three public pilot controls outside the paper sample to check a collector release."""
import gzip
import json
from screen import DETAILS, ROOT, graphql, screen_one

CONTROLS = [
    ('PR_kwDOKfJ31M8AAAABGC-CHg', 'brace-expansion', 'eligible', 'cleared'),
    ('PR_kwDOFMV5Is8AAAABHqNslA', '@fastify/busboy', 'eligible', 'residual'),
    ('PR_kwDOKfJ31M8AAAABGC8Zmg', 'axios', 'excluded', 'named_package_declared_directly'),
]

def main():
    inputs=json.loads(gzip.decompress((ROOT/'data/followup/eligibility/advisories.json.gz').read_bytes()))
    ids=[item[0] for item in CONTROLS]
    records=graphql(DETAILS,{'ids':ids})['nodes']
    for pr,(node_id,package,expected_kind,expected_detail) in zip(records,CONTROLS):
        repo=pr['repository']
        assert pr['id']==node_id
        row=dict(id=node_id,rank=0,repo_id=repo['id'],owner_id=repo['owner']['id'],
                 number=pr['number'],opened=pr['createdAt'],package=package)
        kind,reason,case,_=screen_one(row,pr,inputs['packages'])
        detail=case['clearance'] if case else reason
        assert (kind,detail)==(expected_kind,expected_detail),(repo['nameWithOwner'],pr['number'],kind,detail)
        print(repo['nameWithOwner'],pr['number'],kind,detail,flush=True)

if __name__=='__main__':
    main()
