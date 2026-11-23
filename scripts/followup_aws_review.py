"""Rebuild the outcome-blind AWS eligibility partition from the frozen openings and source receipts."""
import argparse
import gzip
import json
from pathlib import Path
from collect_repositories import write_csv
from followup_eligibility import OUT, advisories, affected_version, api
from followup_enumerate import OUT as DISCOVERY

# One identified target per proposal suffices. Source metadata and all affected
# slots, candidate versions and other possible advisory IDs remain in each review.
TAGS = {
    'brace-expansion':'GHSA-q2hr-2g5m-vwhr',
    'markdown-it':'GHSA-253c-mchw-3w2r',
    'undici':'GHSA-rfgv-xxqx-mfg5',
    'postcss-selector-parser':'GHSA-rj75-hqrm-r3gf',
    'source-map-js':'GHSA-68fv-2mgg-jv7q',
    'sprintf-js':'GHSA-hp3w-g68c-fv3c',
    '@fastify/busboy':'GHSA-gxm5-99cw-xjw9',
    'handlebars':'GHSA-8r5x-fm3f-whwj',
}
COLS='repo pr created_at decision reason package advisory base_sha candidate_sha lockfile advisory_cleared intent_url evidence affected_before_slots candidate_slots'.split()


def review(row):
    out={k:'' for k in COLS}
    out.update({k:row[k] for k in ('repo','pr','created_at')})
    out.update(decision='excluded',intent_url=row['pr_url'])
    author=row['author'].lower()
    if author=='mergify' or row['title'].lower().startswith('merge queue:'):
        out['reason']='Merge queue staging of another submitted PR';return out
    if not row['lock_paths'] and row['files_complete']:
        out['reason']='No npm lockfile change or affirmative proposal to remediate a transitive npm advisory in the opening metadata'
        return out
    dest=OUT/'reviews'/row['repo'].replace('/','--')/(str(row['pr'])+'.json')
    if not dest.exists():
        out['decision']='unresolved';out['reason']='Awaiting review of changed npm files';return out
    ev=json.loads(dest.read_bytes())
    out.update(evidence=str(dest.relative_to(OUT.parents[2])),base_sha=ev['base_sha'],candidate_sha=ev['candidate_sha'])
    title=row['title'].lower()
    matches=[]
    for lock in ev['lockfiles']:
        for pkg,tgt in lock.get('targets',{}).items():
            if pkg not in TAGS or pkg not in title:continue
            if author=='dependabot':
                for job in ev['bot_jobs']:
                    definition=job['definition']
                    creation=' '.join(x for x in definition.get('created',[]) if '| created |' in x)
                    if (definition.get('security-updates-only') is True and
                        any(a['dependency-name']==pkg for a in definition.get('security-advisories',[])) and
                        pkg+' ( from ' in creation):
                        matches.append((pkg,lock,tgt,job['url']))
            elif row['repo']=='aws-actions/aws-elasticbeanstalk-deploy' and row['pr']==96 and pkg=='sprintf-js' and 'dependabot alert #57' in title:
                matches.append((pkg,lock,tgt,row['pr_url']))
    if matches:
        pkg,lock,tgt,intent=matches[0]
        rec=next(r for r in advisories()[pkg] if r['id']==TAGS[pkg])
        before={x['slot']:x['version'] for x in tgt['before'] if rec['id'] in x['advisories']}
        assert before and all(affected_version(rec,v)[0] for v in before.values())
        after=tgt['after']
        status='unknown' if after is None else str(not any(affected_version(rec,v)[0] for v in after.values())).lower()
        listed=api(f"repos/{row['repo']}/pulls/{row['pr']}/commits?per_page=100",True,
                   lambda commits:[dict(sha=c['sha'],date=c['commit']['committer']['date'],title=c['commit']['message'].splitlines()[0]) for c in commits])
        candidate=next((c for c in listed if c['sha']==ev['candidate_sha']),None)
        if not candidate:
            sha=ev['candidate_sha']
            candidate=api(f"repos/{row['repo']}/git/commits/{sha}",True,
                          lambda c:dict(sha=c['sha'],date=c['committer']['date'],title=c['message'].splitlines()[0]))
        assert candidate['date']<=row['created_at'] and not [
            c for c in listed if c['sha']!=ev['candidate_sha'] and c['date']<=row['created_at']]
        assert rec['published']<=candidate['date']
        out.update(decision='eligible',reason='Security-targeted npm proposal with reachable affected transitive copy',
                   package=pkg,advisory=rec['id'],lockfile=lock['path'],advisory_cleared=status,intent_url=intent,
                   affected_before_slots=json.dumps(before,sort_keys=True),candidate_slots=json.dumps(after,sort_keys=True))
    elif any(l.get('baseline_direct',{}).get('axios') for l in ev['lockfiles']) and 'bump axios' in title:
        out['reason']='The security job targeted axios, which was solely a direct dependency'
    elif ev['bot_jobs'] and all(j['definition'].get('security-updates-only') is False for j in ev['bot_jobs']):
        out['reason']='The opening Dependabot job generated version updates with security-updates-only false'
    elif not any(l.get('targets') for l in ev['lockfiles']):
        out['reason']='No documented transitive security target in this proposal or identified affected resolution change'
    else:
        out['decision']='unresolved';out['reason']='Potential security targets require manual adjudication'
    return out


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--through',default='2026-10-19T23:59:59Z')
    args=cli.parse_args()
    records=[json.loads(line) for line in gzip.decompress((DISCOVERY/'prs.jsonl.gz').read_bytes()).splitlines()]
    rows=[review(r) for r in records if r['repo'].startswith('aws-actions/') and r['created_at']<=args.through]
    write_csv(OUT/'aws.csv',COLS,rows)
    from collections import Counter
    print(len(rows),Counter(r['decision'] for r in rows))
    for r in rows:
        if r['decision']!='excluded':print(r['decision'],r['created_at'],r['repo'],r['pr'],r['package'],r['advisory_cleared'])

if __name__=='__main__':main()
