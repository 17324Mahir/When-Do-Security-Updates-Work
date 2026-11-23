"""Rebuild five independent, directly observed CI successes from pinned public evidence."""
import argparse
import csv
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from collect_repositories import ROOT
from recent_console import read_github
from recent_panel import affected_version, load_panel
from reconstruct_graph import reconstruct

OUT = ROOT / 'data/round3/successes'
ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


@dataclass(frozen=True)
class Gate:
    name: str
    steps: tuple
    commands: tuple
    output: tuple
    secondary: bool = False


@dataclass(frozen=True)
class Case:
    repo: str
    pr: int
    package: str
    advisory: str
    bot_run: int
    gates: tuple


CASES = (
    Case('swagger-api/swagger-ui', 11074, 'brace-expansion', 'GHSA-q2hr-2g5m-vwhr', 36654568698, (
        Gate('build', ('Install dependencies', 'Run all tests', 'Build SwaggerUI', 'Test build artifacts'),
             ('npm ci', 'npm run test:unit', 'npm run build', 'npm run test:artifact'),
             ('12 skipped, 866 passed, 878 total', 'webpack 5.105.2 compiled successfully', '3 passed, 3 total')),)),
    Case('mozilla/pdf.js', 22054, 'brace-expansion', 'GHSA-q2hr-2g5m-vwhr', 36996149355, (
        Gate('Test (24)', ('Install dependencies', 'Run CLI unit tests with code coverage'),
             ('npm ci', 'npx gulp unittestcli --coverage --coverage-output build/coverage/unitcli'),
             ('webpack 5.111.1 compiled successfully', "Finished 'generic-legacy'", '1623 specs, 0 failures, 55 pending specs')),)),
    Case('swagger-api/swagger-editor', 5925, 'undici', 'GHSA-4qv8-2p9j-2685', 40521857689, (
        Gate('build', ('Install dependencies', 'Unit tests', 'Build App artifacts', 'E2E Tests'),
             ('npm ci', 'npm test', 'npm run build:app', 'npm run pw:ci'),
             ('2 passed (2)', '✓ built in', '61 passed (')),)),
    Case('processing/p5.js', 9376, 'minimatch', 'GHSA-g3hv-75wg-m249', 41926270107, (
        Gate('test (ubuntu-26.04, chrome)', ('Get node modules', 'Build and test (Ubuntu)'),
             ('npm ci', 'npm test -- --project=unit-tests'), ('2688 passed | 10 skipped | 202 todo (2900)',)),
        Gate('publish', ('Install dependencies', 'Build library'), ('npm ci', 'npm run build'),
             ('rolldown v1.2.14 Finished in',), True))),
    Case('swagger-api/apidom', 5291, 'undici', 'GHSA-4qv8-2p9j-2685', 0, (
        Gate('build', ('Install dependencies', 'Build monorepo', 'Build wasm', 'Build ApiDOM Playground'),
             ('npm ci', 'npm run build:es', 'npm run build:wasm && npm run build:wasm:copy', 'npm run build'),
             ('Successfully ran target build:es for 47 projects', '✓ built in')),
        Gate('test', ('Install dependencies', 'Execute tests in monorepo'), ('npm ci', 'npm run test'),
             ('Successfully ran target test for 48 projects and 94 tasks they depend on', '1382 passing (', '755 passing (')))),
)


def check(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def github(folder, key, repo, suffix):
    return json.loads(read_github(folder / key, 'repos/' + repo + '/' + suffix, offline=True))


def saved(path, expected_url):
    body = path.read_bytes()
    rec = json.loads((path.parent / 'receipt.json').read_bytes())
    check(rec['url'] == expected_url and rec['http_status'] == 200 and
          rec['size_bytes'] == len(body) and rec['sha256'] == digest(body), f'Invalid source {path}')
    return body


def console(case, repo, job, terms, full_logs, import_logs):
    directory = case / 'consoles' / str(job)
    excerpt = directory / 'excerpt.txt'
    receipt = directory / 'receipt.json'
    url = f'https://api.github.com/repos/{repo}/actions/jobs/{job}/logs'
    path = full_logs / f'{job}.log' if full_logs else None
    if import_logs:
        raw = path.read_bytes()
        all_lines = raw.splitlines(keepends=True)
        indices = [i for i, line in enumerate(all_lines, 1)
                   if any(s in ANSI.sub('', line.decode('utf-8')) for s in terms)]
        selected = b''.join(all_lines[i - 1] for i in indices)
        directory.mkdir(parents=True, exist_ok=True)
        excerpt.write_bytes(selected)
        receipt.write_text(json.dumps(dict(url=url, collected_at=datetime.fromtimestamp(
            path.stat().st_mtime, timezone.utc).isoformat(), job=job,
            full_sha256=digest(raw), full_bytes=len(raw), line_numbers=indices,
            excerpt_sha256=digest(selected), excerpt_bytes=len(selected)), indent=2) + '\n')
    r = json.loads(receipt.read_bytes())
    raw = excerpt.read_bytes()
    check(r['url'] == url and r['job'] == job and r['excerpt_sha256'] == digest(raw)
          and r['excerpt_bytes'] == len(raw) and r['line_numbers'] == sorted(set(r['line_numbers']))
          and len(r['line_numbers']) == len(raw.splitlines()), f'Invalid excerpt {job}')
    if path:
        full = path.read_bytes()
        lines = full.splitlines(keepends=True)
        check(digest(full) == r['full_sha256'] and len(full) == r['full_bytes'] and
              b''.join(lines[i - 1] for i in r['line_numbers']) == raw, f'Full console mismatch {job}')
    text = ANSI.sub('', raw.decode('utf-8-sig'))
    check(all(s in text for s in terms), f'Expected console records missing from {job}: ' +
          str([s for s in terms if s not in text]))
    return text


def graph(spec, folder, arm, sha, record):
    manifests = {}
    for stem in ('package', 'package-lock'):
        name = stem + '.json'
        manifests[stem] = json.loads(saved(folder / arm / stem / name,
            f'https://raw.githubusercontent.com/{spec.repo}/{sha}/{name}'))
    edges, _, summary = reconstruct(manifests['package'], manifests['package-lock'],
        dict(repo_id=spec.repo, commit_sha=sha, snapshot_id=sha))
    target = [e for e in edges if e['package_name'] == spec.package]
    check(summary['status'] == 'resolved' and target and all(
        e['is_direct'] == 'false' and e['registry_eligible'] == 'true' for e in target),
        f'No verified transitive graph for {spec.repo} {arm}')
    installed = {e['child_location']: e['installed_version'] for e in target}
    physical = {p: v['version'] for p, v in manifests['package-lock']['packages'].items()
                if p and (v.get('name') or p.rsplit('node_modules/', 1)[-1]) == spec.package}
    check(installed == physical, 'Additional unknown, unreachable or aliased target locations')
    affected = {p: v for p, v in installed.items() if affected_version(record, v)[0]}
    shortest = min((e['dependency_path'] for e in target if not affected or e['child_location'] in affected), key=len)
    return dict(versions=sorted(set(installed.values())), total=len(installed), affected=affected,
                path=shortest, scripts=manifests['package'].get('scripts', {}))


def inspect_gate(spec, gate, case, arm, sha, runs, full_logs, import_logs):
    suffix = '-dist-jobs' if gate.secondary else '-jobs'
    filters = {11074:'Node.js CI', 22054:'CI', 5925:'SwaggerEditor build', 9376:'Testing',
               5291:'ApiDOM Monorepo Build'}
    workflow_name = 'Publish approved pull requests and latest commit to pkg.pr.new' if gate.secondary else filters[spec.pr]
    rs = [r for r in runs if r['event'] == 'push' and r['name'] == workflow_name]
    check(len(rs) == 1, f'Ambiguous push workflow {spec.repo} {arm} {workflow_name}')
    run = rs[0]
    jobs = github(case, arm + suffix, spec.repo, f'actions/runs/{run["id"]}/jobs?per_page=100')['jobs']
    j, = [j for j in jobs if j['name'] == gate.name]
    check(run['conclusion'] == j['conclusion'] == 'success' and run['head_sha'] == j['head_sha'] == sha and
          j['status'] == 'completed' and j['run_id'] == run['id'], 'Job/run/revision mismatch')
    steps = {s['name']: s['conclusion'] for s in j['steps']}
    check(all(steps.get(step) == 'success' for step in gate.steps), f'Missing successful step {j["id"]}')
    key = 'dist-workflow' if gate.secondary else 'workflow'
    workflow = saved(case / arm / key / Path(run['path']).name,
                     f'https://raw.githubusercontent.com/{spec.repo}/{sha}/{run["path"]}')
    for command in gate.commands:
        check(command in workflow.decode(), 'Workflow does not declare the command')
    terms = (f'Z {sha}', 'added ', *(f'##[group]Run {c}' for c in gate.commands), *gate.output)
    log = console(case, spec.repo, j['id'], terms, full_logs, import_logs)
    check(re.search(r'Z ' + sha + r'\s*$', log, re.M) and re.search(r'added [0-9]+ packages', log),
          'Exact checked-out SHA and completed install required')
    for c in gate.commands:
        check(re.search(r'##\[group\]Run ' + re.escape(c) + r'\s*$', log, re.M), 'Console command differs')
    return dict(url=j['html_url'], digest=digest(workflow), workflow=run['workflow_id'],
                branch=run['head_branch'], name=j['name'])


def verify(spec, full_logs, import_logs):
    case = OUT / 'cases' / spec.repo / str(spec.pr)
    pr = github(case, 'pr', spec.repo, f'pulls/{spec.pr}')
    head = pr['merge_commit_sha']
    c = github(case, 'landed', spec.repo, f'commits/{head}?per_page=100')
    base = c['parents'][0]['sha']
    paths = set(f['filename'] for f in c['files'])
    check(pr['number'] == spec.pr and c['sha'] == head and pr['merged_at'] and
          '2026-08-24' <= pr['merged_at'] < '2026-11-23' and
          'package-lock.json' in paths and paths <= {'package.json','package-lock.json'},
          f'Unexpected PR revision or changes {spec.repo}')
    rec = load_panel('recent', pr['merged_at'])[(spec.package, spec.advisory)]
    before = graph(spec, case, 'baseline', base, rec)
    after = graph(spec, case, 'candidate', head, rec)
    check(before['scripts'] == after['scripts'] and before['affected'] and not after['affected'],
          'Expected unchanged scripts and all named advisory copies cleared')
    if spec.bot_run:
        day = pr['created_at'][:10]
        runs = github(case, 'day-updaters', spec.repo, f'actions/runs?event=dynamic&created={day}&per_page=100')
        bot_run, = [r for r in runs['workflow_runs'] if r['id'] == spec.bot_run]
        jobs = github(case, 'bot-jobs', spec.repo, f'actions/runs/{spec.bot_run}/jobs?per_page=100')['jobs']
        bot, = [j for j in jobs if j['name']=='Dependabot']
        check(pr['user']['login']=='dependabot[bot]' and bot_run['event']=='dynamic' and
              spec.package in bot_run['name'] and bot['started_at'] <= pr['created_at'] and
              datetime.fromisoformat(pr['created_at']) <= datetime.fromisoformat(bot['completed_at']) + timedelta(seconds=10)
              and bot['run_id']==spec.bot_run and bot['conclusion']=='success', 'Security updater does not match PR')
        log = console(case, spec.repo, bot['id'], (f'Starting security update job for {spec.repo}',
                      f'| created | {spec.package} ( from '), full_logs, import_logs)
        pairs = re.findall(re.escape(spec.package) + r' \( from ([\d.]+) to ([\d.]+) \)', log)
        check(any(old in before['affected'].values() and new in after['versions'] for old,new in pairs),
              'The bot version pair does not match the lockfile change')
        intent = bot['html_url']
    else:
        check('address [#security/323]' in (pr['body'] or '') and spec.package in pr['title'],
              'Human PR does not identify the remediation')
        intent = pr['html_url']
    jobs = {}
    for arm, sha in [('baseline', base), ('candidate', head)]:
        runs = github(case, arm+'-runs', spec.repo, f'actions/runs?head_sha={sha}&per_page=100')['workflow_runs']
        jobs[arm] = [inspect_gate(spec, g, case, arm, sha, runs, full_logs, import_logs) for g in spec.gates]
    identities = lambda arm: [(j['workflow'], j['digest'], j['branch'], j['name']) for j in jobs[arm]]
    check(identities('baseline') == identities('candidate') and all(
          j['branch']==pr['base']['ref'] for j in jobs['candidate']), 'Workflow or branch differs')
    return dict(repo=spec.repo, pr=spec.pr, pr_url=pr['html_url'], base_sha=base, candidate_sha=head,
                ci_revision=head, package=spec.package, advisories=spec.advisory, outcome='SUCCESS',
                ci_repo=spec.repo, evidence_scope='green_first_parent_and_landed_push',
                baseline_ci='|'.join(j['url'] for j in jobs['baseline']), candidate_ci='|'.join(j['url'] for j in jobs['candidate']),
                review=str(case.relative_to(ROOT)), original_cohort_repo=str(spec.repo in COHORT).lower(),
                in_new_package_panel='true', upstream_ci='true', merged_at=pr['merged_at'], pr_head_sha=pr['head']['sha'],
                security_evidence=intent, changed_files='|'.join(sorted(paths)), baseline_dependency_path=before['path'],
                before_versions='|'.join(before['versions']), after_versions='|'.join(after['versions']),
                affected_before=len(before['affected']), affected_after=0, install='pass', build='pass', tests='pass',
                verified_output=' | '.join(s for g in spec.gates for s in g.output))


with (ROOT / 'data/audit/cohort.csv').open(newline='') as f:
    COHORT = {r['repo_id'] for r in csv.DictReader(f)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--full-logs', type=Path, help='Optional directory of public GitHub bytes named <job_id>.log')
    p.add_argument('--import-logs', action='store_true', help='Create excerpts from supplied upstream full logs')
    args=p.parse_args()
    if args.import_logs and not args.full_logs: p.error('--import-logs requires --full-logs')
    rows = [verify(spec,args.full_logs,args.import_logs) for spec in CASES]
    prior = ROOT/'data/recent_round/reviewed_paths.csv'
    with prior.open(newline='') as f:
        existing={(r['repo'],r['base_sha'],r['candidate_sha']) for r in csv.DictReader(f)}
    unique={(r['repo'],r['base_sha'],r['candidate_sha']) for r in rows}
    check(len(unique)==len(rows) and not (existing & unique),'Duplicate path')
    with (OUT/'reviews.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(f'{len(rows)} new complete successes, {len({r["repo"] for r in rows})} repositories.')


if __name__ == '__main__':
    main()
