"""Check the two security PRs whose revisions have passing, failing and repaired CI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import re

from collect_repositories import ROOT, capture, write_csv
from recent_console import read_github
from recent_panel import affected_version, load_panel
from reconstruct_graph import reconstruct

OUT = ROOT / 'data/round3/paired'
CASES = {
    'fwgadmin/mnemo': (117, [
        ('423a23a0f9966e4eaa754dd92de168964198c5d3', 43457657127, 131995943590),
        ('7b06c9b2bd8d1cf1259de308ea0aab8fed183ab8', 43460352410, 132005290637),
        ('b10ec5c3acbdfb55122919818580a5ff22c53972', 43461139841, 132008054640)]),
    'IBM/data-product-exchange-node-sdk': (38, [
        ('116f6f8a83cf071e80a67a7c9d3e4a6d5e951150', 41396365223, 125118447842),
        ('e85167098cad1ac9ff430de89287d179cb11104a', 41446238573, 125279903734),
        ('9e0356b692f7f0d1d49a0e64a27c83398cd0aed5', 41449085793, 125289509062)]),
}


def github(repo, route, offline):
    stem = route.replace('/', '-').replace('?', '_')
    folder = OUT / 'raw' / repo.split('/')[0] / (route.split('/')[0] + '-' + stem)
    return read_github(folder, 'repos/' + repo + '/' + route, offline)


def load_arm(repo, spec, offline):
    sha, rid, jid = spec
    get = lambda route: json.loads(github(repo, route, offline))
    run = get(f'actions/runs/{rid}')
    job = get(f'actions/jobs/{jid}')
    assert run['repository']['full_name'].lower() == repo.lower()
    assert job['head_sha'] == run['head_sha'] == sha and job['run_id'] == rid
    assert run['conclusion'] == job['conclusion'] and job['conclusion'] in {'success', 'failure'}
    log = github(repo, f'actions/jobs/{jid}/logs', offline).decode('utf-8-sig')
    log = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', log)
    checkout = re.search(r'git log -1 --format=%H\s*\n[^\n]*?([0-9a-f]{40})', log)[1]
    commit = get('commits/' + sha)
    tree = commit['commit']['tree']['sha']
    if checkout != sha:
        assert get('commits/' + checkout)['commit']['tree']['sha'] == tree
    documents = []
    for name in ('package', 'package-lock'):
        path = OUT / 'inputs' / repo.split('/')[0] / sha / name
        if offline and not (path / 'receipt.json').is_file():
            raise FileNotFoundError(path)
        raw, _ = capture(path, name + '.json', f'https://raw.githubusercontent.com/{repo}/{sha}/{name}.json')
        documents.append(json.loads(raw.read_bytes()))
    manifest, lock = documents
    edges, _, summary = reconstruct(manifest, lock, dict(repo_id=repo, snapshot_id=sha, commit_sha=sha))
    return dict(sha=sha, checkout=checkout, tree=tree, commit=commit, job=job, workflow=run['workflow_id'],
                log=log, manifest=manifest, lock=lock, edges=edges, graph=summary['status'])


def versions(arm, name):
    copies = [e for e in arm['edges'] if e['package_name'] == name]
    assert copies and all(e['is_direct'] == 'false' for e in copies)
    return sorted({e['installed_version'] for e in copies})


def review(repo, offline):
    number, specs = CASES[repo]
    with ThreadPoolExecutor(max_workers=3) as workers:
        arms = list(workers.map(lambda spec: load_arm(repo, spec, offline), specs))
    base, failed, fixed = arms
    pr = json.loads(github(repo, f'pulls/{number}', offline))
    commits = json.loads(github(repo, f'pulls/{number}/commits?per_page=100', offline))
    assert pr['base']['repo']['full_name'].lower() == repo.lower()
    assert pr['head']['sha'] == fixed['sha'] and commits[0]['sha'] == failed['sha']
    assert commits[0]['parents'][0]['sha'] == base['sha']
    assert [a['job']['conclusion'] for a in arms] == ['success', 'failure', 'success']
    assert len({a['workflow'] for a in arms}) == len({a['job']['name'] for a in arms}) == 1
    return pr, arms


def outcomes(repo, offline):
    pr, arms = review(repo, offline)
    base, failed, repaired = arms
    mnemo = repo == 'fwgadmin/mnemo'
    package = 'brace-expansion' if mnemo else 'minimatch'
    panel = load_panel('recent', failed['commit']['commit']['committer']['date'])
    assert 'security' in (pr['title'] + pr['body']).lower() or 'CVE-' in pr['title']
    assert base['manifest']['scripts'] == failed['manifest']['scripts'] == repaired['manifest']['scripts']
    files = lambda a: {f['filename'] for f in a['commit']['files']}
    for a in arms:
        # Include bundled and nested copies, even when they lack a registry tarball URL.
        locked = {v['version'] for k,v in a['lock']['packages'].items() if k.endswith('/' + package)}
        assert set(versions(a, package)) == locked
        assert 'npm ci' in a['log']
    if mnemo:
        assert 'brace-expansion' in pr['body'] and all(a['graph'] == 'resolved' for a in arms)
        assert files(failed) <= {'CHANGELOG.md','apps/mnemo-mobile/package-lock.json','package-lock.json',
                                 'package.json','src/main/attachmentProtocol.ts'}
        assert files(repaired) == {'CHANGELOG.md','package-lock.json','package.json'}
        assert repaired['commit']['parents'][0]['sha'] == failed['sha']
        assert all('node-version: 22.12.0' in a['log'] for a in arms)
        old_slots, new_slots = (a['lock']['packages'] for a in (failed, repaired))
        changed_slots = {k for k in old_slots.keys() | new_slots.keys() if old_slots.get(k) != new_slots.get(k)}
        assert changed_slots == {'node_modules/undici', 'node_modules/jsdom/node_modules/undici'}
        assert set(failed['manifest']['overrides'].items()) - set(repaired['manifest']['overrides'].items()) == {('undici@^8', '^8.12.2')}
        assert set(repaired['manifest']['overrides'].items()) - set(failed['manifest']['overrides'].items()) == {('undici@^8', '8.10.1')}
        assert [next(v for v in versions(a,'undici') if v.startswith('8.')) for a in arms] == ['8.10.1','8.12.3','8.10.1']
        assert failed['log'].count('Failed to start forks worker for test files') == 4
        assert 'node_modules/undici/lib/interceptor/decompress.js' in failed['log']
        assert "Cannot read properties of undefined (reading 'bind')" in failed['log']
        assert re.search(r'Tests\s+47 passed \(47\)', failed['log'])
        stage = 'Typecheck and test'
        for a in (base,repaired):
            for n in (64,22):
                assert re.search(rf'Tests\s+{n} passed \({n}\)',a['log'])
            for name in ('Build CLI and MCP bundles','Build renderer'):
                assert (name,'success') in [(s['name'],s['conclusion']) for s in a['job']['steps']]
        advisories = [g for (pkg,g),r in sorted(panel.items()) if pkg == package
                      and any(affected_version(r,v)[0] for v in versions(base,package))
                      and all(not affected_version(r,v)[0] for a in arms[1:] for v in versions(a,package))]
        assert len(advisories) == 6
        notes = ('Four Vitest workers failed inside undici 8.12.3 on Node 22.12.0. The submitted change was grouped.',
                 'Kept the brace-expansion fixes and restored the undici 8 branch to 8.10.1. All 64 unit and 22 integration tests passed, as did the builds. Other advisories remained.')
    else:
        assert pr['title'].find('CVE-2026-118764') >= 0
        assert base['graph'] == repaired['graph'] == 'resolved' and failed['graph'] == 'partial'
        assert files(failed) == {'package.json', 'package-lock.json'}
        stage = 'Install dependencies'
        assert 'npm error code EUSAGE' in failed['log'] and 'Missing: minimatch@11.0.4 from lock file' in failed['log']
        advisories = ['GHSA-g3hv-75wg-m249']
        advisory = panel[package,advisories[0]]
        assert 'CVE-2026-118764' in advisory['aliases']
        assert '9.0.7' in versions(base,package) and affected_version(advisory,'9.0.7')[0]
        assert '11.0.4' in versions(repaired,package) and not affected_version(advisory,'11.0.4')[0]
        assert all(a['lock']['packages']['node_modules/npm/node_modules/minimatch']['version'] == '10.2.5' for a in arms)
        assert affected_version(advisory,'10.2.5')[0]
        for a in (base,repaired):
            assert re.search(r'Tests:\s+234 passed, 234 total',a['log'])
            assert ('Run Build','success') in [(s['name'],s['conclusion']) for s in a['job']['steps']]
        notes = ('npm ci rejected the package/lock-only revision with EUSAGE and missing entries. The underlying lock graph is incomplete.',
                 'The build and 234 tests passed, but npm still bundled affected minimatch 10.2.5. No verified success.')
    assert [s['name'] for s in failed['job']['steps'] if s['conclusion']=='failure'] == [stage]
    rows = []
    for i, a in enumerate((failed,repaired)):
        rows.append(dict(repo=repo, pr=pr['number'], pr_url=pr['html_url'], base_sha=base['sha'], candidate_sha=a['sha'],
                         ci_revision=a['checkout'], candidate_tree=a['tree'], package=package, advisories='|'.join(advisories),
                         outcome=('FAILURE', 'SUCCESS' if mnemo else 'UNKNOWN')[i],
                         gate=(('test' if mnemo else 'install'), ('success' if mnemo else 'clearance'))[i],
                         baseline_ci=base['job']['html_url'], candidate_ci=a['job']['html_url'],
                         locked_before='|'.join(versions(base,package)), locked_after='|'.join(versions(a,package)),
                         note=notes[i]))
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', action='store_true')
    options = parser.parse_args()
    rows = [row for repo in CASES for row in outcomes(repo, options.offline)]
    write_csv(OUT / 'reviewed_paths.csv', list(rows[0]), rows)
    for row in rows:
        print(row['repo'], row['candidate_sha'][:8], row['outcome'], row['gate'])
