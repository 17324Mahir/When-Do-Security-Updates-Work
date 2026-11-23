"""Reconstruct pre-opening npm/cli source stacks using the archived public source metadata."""
import gzip
import hashlib
import json
from datetime import datetime
from pathlib import Path

from collect_repositories import ROOT
from recent_console import read_github
from urllib.parse import urlencode

HISTORY = ROOT / 'data/followup/lineage'
RAW = HISTORY / 'npm-stacks'
NUMBERS = (10076, 10079, 10080, 10088, 10089, 10174)


def rebuild(number):
    name = str(number)
    def api(tag,route):
        return json.loads(read_github(RAW/f'{number}-{tag}', 'repos/npm/cli/'+route, offline=True))
    path = RAW / (name + '-timeline.json.gz')
    blob = gzip.decompress(path.read_bytes())
    receipt = json.loads((RAW / (name + '-timeline.receipt.json')).read_bytes())
    assert hashlib.sha256(blob).hexdigest() == receipt['sha256']
    pr = json.loads(blob)['data']['repository']['pullRequest']
    assert pr['number'] == number and not pr['timelineItems']['pageInfo']['hasNextPage']
    nodes = pr['timelineItems']['nodes']
    forces = [e for e in nodes if e['__typename']=='HeadRefForcePushedEvent']
    assert not any(e['__typename'] in {'BaseRefChangedEvent','BaseRefForcePushedEvent'} for e in nodes)
    first_force = min(forces,key=lambda e:e['createdAt']) if forces else None
    tip = first_force['beforeCommit']['oid'] if first_force else pr['headRefOid']
    created = pr['createdAt']
    query = urlencode({'sha':pr['baseRefName'], 'until':created, 'per_page':1})
    base = api('base-branch-at-opening','commits?'+query)[0]['sha']
    comparison = api('opening-comparison',f'compare/{base}...{tip}?per_page=100')
    assert comparison['merge_base_commit']['sha'] == base
    chain = comparison['commits']
    assert len(chain) == comparison['total_commits'] and chain[-1]['sha']==tip
    parent = base
    stack = []
    for commit in chain:
        assert [p['sha'] for p in commit['parents']]==[parent] and commit['commit']['committer']['date']<=created
        parent=commit['sha']
        stack.append(dict(sha=parent,committer_date=commit['commit']['committer']['date'],
                          title=commit['commit']['message'].splitlines()[0]))
    lag = datetime.fromisoformat(created) - datetime.fromisoformat(stack[-1]['committer_date'])
    reviews = api('reviews',f'pulls/{number}/reviews?per_page=100')
    dated = [dict(commit_id=r['commit_id'],submitted_at=r['submitted_at']) for r in reviews if r.get('submitted_at') and r.get('commit_id')]
    sources = [str((RAW/f'{number}-timeline.json.gz').relative_to(ROOT)),
               str((RAW/f'{number}-opening-comparison/receipt.json').relative_to(ROOT)),
               str((RAW/f'{number}-base-branch-at-opening/receipt.json').relative_to(ROOT))]
    return dict(repo='npm/cli', pr=number, created_at=created, base_sha=base, candidate_sha=tip,
                source_branch_tip_at_opening=base, force_push=bool(forces), earliest_force_push=first_force,
                initial_stack=stack, first_review_source_revision=dated[0] if dated else None,
                tip_commit_to_open_seconds=int(lag.total_seconds()), source_evidence=sources,
                opening_identity_basis='Source reconstruction from contiguous pre-opening stack ending at first pre-force tip or original visible head. Target branch tip matched the stack parent. No direct opened-event snapshot in the sampled GH Archive hours.')

if __name__=='__main__':
    records=[rebuild(n) for n in NUMBERS]
    (HISTORY/'npm-stacks.json').write_text(json.dumps(records,indent=2)+'\n')
    print(f'Verified {len(records)} pre-opening source stacks against the archived branch histories.')
