"""Build the cumulative milestone ledger from adjudicated upstream revision pairs."""
from collections import Counter
import re

from collect_repositories import ROOT, write_csv
from recent_panel import NAMES
from report_recent_round import read

DATA = ROOT / 'data'
OUT = DATA / 'round3'
SOURCES = [
    'recent_round/reviewed_paths.csv',
    'round3/paired/reviewed_paths.csv',
    'round3/builds/verified_builds.csv',
    'round3/regressions/reviewed_paths.csv',
    'round3/successes/reviews.csv',
]
FIELDS = ('repo pr pr_url base_sha candidate_sha ci_revision package advisories outcome gate gate_detail '
          'baseline_ci candidate_ci original_cohort_repo in_package_panel round source').split()


def collect():
    cohort = {r['repo_id'].lower() for r in read(DATA / 'audit/cohort.csv')}
    observations = []
    seen = set()
    for source in SOURCES:
        prior = source == SOURCES[0]
        for r in read(DATA / source):
            outcome = r['outcome'].upper()
            if outcome not in ('SUCCESS','FAILURE') or r.get('upstream_ci','true').lower() != 'true':
                continue
            repo = r['repo']
            if outcome == 'SUCCESS':
                gate = detail = 'success'
            elif prior:
                gate = detail = 'install'
            else:
                detail = r.get('failed_gate') or r['gate'].lower()
                gate = {'production_build_test':'test', 'test_harness':'test'}.get(detail, detail)
            if gate not in {'success','install','build','test'}:
                raise ValueError(f'Unrecognized gate in {source}: {gate}')
            if any(not re.fullmatch(r'[0-9a-f]{40}', r[k]) for k in ['base_sha','candidate_sha','ci_revision']):
                raise ValueError(f'Incomplete revision in {source}: {repo}')
            key = repo.lower(), r['candidate_sha']
            if key in seen or r['base_sha'] == r['candidate_sha']:
                raise ValueError(f'Duplicate or unchanged candidate: {key}')
            seen.add(key)
            url_root = f'https://github.com/{repo.lower()}/actions/runs/'
            for k in ('baseline_ci','candidate_ci'):
                if not r[k].lower().startswith(url_root) or r['baseline_ci'] == r['candidate_ci']:
                    raise ValueError(f'Expected distinct paired upstream jobs for {key}')
            if not r['package'] or not re.fullmatch(r'GHSA-[\w-]+(?:\|GHSA-[\w-]+)*',r['advisories']):
                raise ValueError(f'Missing package/advisory for {key}')
            observations.append(dict(r, pr_url=f"https://github.com/{repo}/pull/{r['pr']}", outcome=outcome,
                     gate=gate, gate_detail=detail, original_cohort_repo=str(repo.lower() in cohort).lower(),
                     in_package_panel=str(all(name in NAMES for name in r['package'].split('|'))).lower(),
                     source=source, round='previous' if prior else 'current'))
    return [{k:r[k] for k in FIELDS} for r in observations]


def summary(scope, rows):
    count = Counter(r['gate'] for r in rows)
    return dict(scope=scope, outcomes=len(rows), prs=len({r['pr_url'].lower() for r in rows}),
                repositories=len({r['repo'].lower() for r in rows}), successes=count['success'],
                failures=len(rows)-count['success'], install_failures=count['install'],
                build_failures=count['build'], test_failures=count['test'],
                distinct_advisories=len({ghsa for r in rows for ghsa in r['advisories'].split('|')}))


def main():
    rows = collect()
    counts = [summary('all',rows)]
    for key,field,value in [('previous','round','previous'),('current','round','current'),
                            ('original cohort','original_cohort_repo','true'),('additional repositories','original_cohort_repo','false'),
                            ('17-package panel','in_package_panel','true'),('additional packages','in_package_panel','false')]:
        counts.append(summary(key,[r for r in rows if r[field]==value]))
    previous = counts[1]
    if (previous['outcomes'],previous['successes'],previous['install_failures']) != (10,7,3):
        raise ValueError('The frozen checkpoint no longer reconciles')
    write_csv(OUT / 'verified_outcomes.csv', FIELDS, rows)
    write_csv(OUT / 'counts.csv', list(counts[0]), counts)
    for row in counts:
        print(row)


if __name__ == '__main__':
    main()
