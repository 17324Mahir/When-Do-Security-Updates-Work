"""Retain upstream job consoles and review test scope for both sides of an opening."""
import base64
import binascii
import gzip
import hashlib
import json
import os
import re
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

try:
    from .collect_repositories import utc_now, sha256
except ImportError:  # Direct invocation by the project scripts.
    from collect_repositories import utc_now, sha256

SHA = re.compile(r'[0-9a-f]{40}')
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
STAMP = re.compile(r'^\d{4}-\d\d-\d\dT[0-9:.]+Z\s?')
CHECKOUT = re.compile(r'\[command\].*\bgit(?:\.exe)? (?:log -1.*%H|rev-parse HEAD)\s*$')
TEST_SCRIPT = re.compile(r'(?:vitest(?: run)?|jest|mocha|ava|tap|node --test)(?: [\w./:=*-]+)*$')
TEST_SUMMARY = re.compile(r'^(?:Tests\s*:?\s*.*?\b[1-9]\d* (?:passed|failed)\b|# (?:pass|fail) [1-9]\d*\b|[1-9]\d* (?:passing|failing)\b)', re.I)
SWITCH = re.compile(r'\b(?:git(?:\.exe)? (?:checkout|switch|reset --hard|worktree)|gh pr checkout)\b')
REPO = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')


def atomic_write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


class Sources:
    """Archive changing discovery responses by content and preserve route/error provenance."""
    def __init__(self, root, api):
        self.root, self.api = root, api
        self.routes, self.errors, self.responses = {}, [], {}

    def get(self, route):
        if route not in self.responses:
            try:
                data = self.api(route)
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                self.errors.append({'route': route, 'type': type(exc).__name__,
                                    'status': getattr(exc, 'status', None)})
                data = None
            if data is not None:
                raw = json_bytes(data)
                path = Path('metadata') / (sha256(raw) + '.json')
                if not (self.root / path).exists():
                    atomic_write(self.root / path, raw)
                self.routes[route] = str(path)
            self.responses[route] = data
        return self.responses[route]

    def pages(self, route, key=None):
        sep = '&' if '?' in route else '?'
        page, count = 1, 0
        while True:
            result = self.get(f'{route}{sep}per_page=100&page={page}')
            if result is None:
                return
            group = result[key] if key else result
            yield from group
            count += len(group)
            if len(group) < 100 or (key and count >= result.get('total_count', count + 1)):
                return
            page += 1

    def console(self, repo, job):
        jid = int(job['id'])
        route = f'repos/{repo}/actions/jobs/{jid}/logs'
        directory = Path('jobs') / str(jid)
        receipt = self.root / directory / 'receipt.json'
        archive = self.root / directory / 'console.gz'
        if receipt.exists():
            info = json.loads(receipt.read_bytes())
            raw = gzip.decompress(archive.read_bytes())
            if info['source'] != route or sha256(raw) != info['sha256']:
                raise ValueError(f'Console verification failed for job {jid}')
            return info, raw
        if job.get('status') != 'completed':
            return {'status': 'pending', 'source': route}, None
        if job.get('conclusion') == 'skipped':
            return {'status': 'skipped', 'source': route}, None
        try:
            if hasattr(self.api, 'raw'):
                raw = self.api.raw(route)
            else:
                proc = subprocess.run(['gh', 'api', '--hostname', 'github.com', '--method', 'GET',
                                       '--allow-escape-sequences', route], capture_output=True, timeout=180)
                if proc.returncode:
                    # Do not persist redirect tokens or a provider's error body.
                    code = re.search(rb'HTTP (\d{3})', proc.stderr)
                    status = int(code[1]) if code else None
                    return {'status': 'unavailable', 'source': route,
                            'http_status': status, 'reason': unavailable_reason(status)}, None
                raw = proc.stdout
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            return {'status': 'unavailable', 'source': route,
                    'http_status': getattr(exc, 'status', None), 'error_type': type(exc).__name__,
                    'reason': unavailable_reason(getattr(exc, 'status', None))}, None
        if not raw:
            return {'status': 'empty', 'source': route}, None
        info = {'status': 'saved', 'source': route, 'captured_at': utc_now(), 'raw_bytes': len(raw),
                'sha256': sha256(raw), 'path': str(directory / 'console.gz')}
        atomic_write(archive, gzip.compress(raw, mtime=0))
        atomic_write(receipt, json_bytes(info))
        return info, raw


def unavailable_reason(status):
    if status == 403:
        return 'provider_denied_access'
    if status == 410:
        return 'provider_reports_gone'
    return 'download_unavailable'


def relative_directory(value):
    """Accept literal repository-relative paths with no shell or traversal semantics."""
    if not isinstance(value, str):
        return None
    path = value.removeprefix('./')
    if path in ('', '.'):
        return '.' if value in ('.', './') else None
    if any(not re.fullmatch(r'[A-Za-z0-9_@][A-Za-z0-9_.@-]*', part) for part in path.split('/')):
        return None
    return path


@lru_cache(maxsize=128)
def workflow_document(data):
    """Read public YAML as data only. If a safe parser is unavailable, require log-only proof."""
    if not data or len(data) > 256_000:
        return {}
    try:
        import yaml
    except ImportError:
        # macOS ships Ruby and Psych, so the collector needs no installed Python package.
        parser = ('STDOUT.write(JSON.generate(YAML.safe_load(STDIN.read, '
                  'permitted_classes: [], permitted_symbols: [], aliases: false)))')
        try:
            result = subprocess.run(['ruby', '-ryaml', '-rjson', '-e', parser], input=data,
                                    capture_output=True, timeout=4)
            doc = json.loads(result.stdout) if result.returncode == 0 else {}
        except (OSError, subprocess.SubprocessError, ValueError):
            return {}
    else:
        try:
            doc = yaml.safe_load(data)
        except (yaml.YAMLError, ValueError, RecursionError):
            return {}
    return doc if isinstance(doc, dict) else {}


def workflow_directories(doc, job_name):
    """Map literal commands to directories only in one directly identified shell job."""
    jobs = doc.get('jobs') or {}
    if not isinstance(jobs, dict):
        return {}
    matching = [j for k,j in jobs.items() if isinstance(j,dict) and j.get('name',k) == job_name]
    if len(matching) != 1:
        return {}
    job = matching[0]
    if job.get('uses') or job.get('container') or not isinstance(job.get('steps'), list):
        return {}
    options = {}
    for layer in (doc,job):
        defaults = layer.get('defaults',{})
        if not isinstance(defaults,dict) or not isinstance(defaults.get('run',{}),dict):
            return {}
        options.update(defaults.get('run',{}))
    result = {}
    for step in job['steps']:
        if not isinstance(step,dict) or not isinstance(step.get('run'),str):
            continue
        command = step['run'].strip()
        shell = step.get('shell',options.get('shell'))
        directory = relative_directory(step.get('working-directory',options.get('working-directory','.')))
        if shell not in {None,'bash','sh'}:
            directory = None
        # Duplicate command text could refer to a different step/default directory.
        result[command] = directory if command not in result else None
    return result


def test_blocks(lines, repo, workflow_dirs=None):
    """Extract executed npm test scripts, their runner output and directory evidence."""
    starts = [i for i, line in enumerate(lines) if line.startswith(('##[group]Run ', 'Post job cleanup.', 'Complete job'))]
    rootname = re.escape(repo.split('/')[1])
    workdir = re.compile(r'(?:^|\s)(?:/home/runner/work|/__w|/Users/runner/work)/' + rootname +
                         '/' + rootname + r'(?P<suffix>/[^\s]*)?\s*$', re.I)
    root_checkout = next((i+1 for i,line in enumerate(lines)
                          if line.startswith('[command]') and 'git config --global --add safe.directory ' in line
                          and (m := workdir.search(line)) and not m['suffix']), None)
    result = []
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        command = lines[start].removeprefix('##[group]Run ')
        parsed = re.fullmatch(r'npm (?:--prefix (\S+) )?(?:run )?test(?: --[\w=-]+)*', command)
        if not parsed:
            continue
        prefix = relative_directory(parsed[1] or '.')
        if prefix is None:
            continue
        block = lines[start:end]
        banners = [(i,m) for i,line in enumerate(block)
                   if (m := re.fullmatch(r'(> \S+@\S+ test)(?: (/.+))?',line))]
        if len(banners) != 1:
            continue
        i, banner = banners[0]
        if i + 1 >= len(block) or not block[i + 1].startswith('> '):
            continue
        script = block[i + 1][2:]
        if not TEST_SCRIPT.fullmatch(script):
            continue
        dirs, origins, summaries = [], [], []
        if banner[2] and (m := workdir.search(banner[2])):
            dirs.append({'path':(m['suffix'] or '').strip('/') or '.', 'line':start+i+1,'basis':'npm_script_banner'})
        for offset, line in enumerate(block[i + 2:], i + 2):
            source_line = start + offset + 1
            m = workdir.search(line)
            if m:
                directory = (m['suffix'] or '').strip('/') or '.'
                if re.match(r'^RUN\s+v?\d',line):
                    dirs.append({'path':directory, 'line':source_line, 'basis':'test_runner_directory'})
                elif re.match(r'^npm (?:verbose|verb) cwd ',line):
                    origins.append((directory,source_line,'npm_invocation_directory'))
            if TEST_SUMMARY.search(line):
                summaries.append({'text': line[:240], 'line': source_line})
        if root_checkout and root_checkout < start and (workflow_dirs or {}).get(command) is not None:
            origins.append((workflow_dirs[command],root_checkout,'workflow_directory_and_checkout_root'))
        for origin,source_line,basis in origins:
            resolved = '/'.join(p for p in (origin,prefix) if p != '.') or '.'
            dirs.append({'path':resolved,'line':source_line,'basis':basis,'npm_prefix':prefix,'invoked_in':origin})
        if summaries:
            result.append({'command': command, 'command_line': start + 1, 'banner': banner[1],
                           'banner_line': start + i + 1, 'script': script, 'directories': dirs,
                           'summaries': summaries[:4]})
    return result


def checkout(lines, repo):
    current, observations, last_sha_line, other = None, [], -1, False
    for i, line in enumerate(lines):
        if line.startswith('Syncing repository: '):
            current = line.split(': ', 1)[1].lower()
            other |= current != repo.lower()
        if current == repo.lower() and CHECKOUT.search(line) and i+1 < len(lines):
            value = lines[i+1].strip("'")
            if SHA.fullmatch(value):
                observations.append({'sha': value, 'line': i+2})
                last_sha_line = i+1
    # Commands after checkout can move a job away from the revision the workflow advertises.
    unsafe = other or len(observations) != 1 or any(SWITCH.search(x) for x in lines[last_sha_line+1:])
    return observations, unsafe


def tree(sources, prefix, sha):
    if not SHA.fullmatch(sha or ''):
        return None
    obj = sources.get(f'{prefix}/git/commits/{sha}') or {}
    return (obj.get('tree') or {}).get('sha') if obj.get('sha') == sha else None


def manifest(sources, prefix, ref, component, opening, side):
    file = 'package.json' if component == '.' else f'{component}/package.json'
    # Use the exact manifest already deposited alongside this side's lockfile.
    for art in opening.get('artifacts', []):
        if art['side'] != side or art['path'] != file or art['revision'] != ref:
            continue
        oid = art['git_blob_sha']
        if not SHA.fullmatch(oid) or art['mode'] not in {'100644', '100755'}:
            return {}
        data = (sources.root.parent / 'objects' / oid).read_bytes()
        if sha256(data) != art['sha256']:
            raise ValueError(f'Manifest integrity check failed for {side} {file}')
        try:
            doc = json.loads(data)
            return doc if isinstance(doc, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}
    raw = sources.get(f'{prefix}/contents/{quote(file, safe="/")}?ref={ref}') or {}
    if raw.get('encoding') != 'base64':
        return {}
    try:
        data = base64.b64decode(raw['content'])
        blob = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
        result = json.loads(data)
        return result if raw.get('sha') == blob and isinstance(result, dict) else {}
    except (ValueError, KeyError, binascii.Error):
        return {}


def discover_jobs(repo, refs, sha, sources, arm):
    prefix = f'repos/{repo}'
    runs, jobs, linked = {}, {}, []

    def upstream(run):
        return (run.get('repository') or {}).get('full_name', '').casefold() == repo.casefold()

    def add_run(run):
        rid = int(run['id'])
        if rid in runs:
            return
        runs[rid] = run
        workflow = {k: run.get(k) for k in ('id', 'html_url', 'head_sha', 'event', 'path', 'status',
                                              'conclusion', 'run_attempt')}
        path = workflow['path'] or ''
        if path.startswith('.github/workflows/') and path.endswith(('.yml', '.yaml')):
            route = f'{prefix}/contents/{quote(path, safe="/")}?ref={sha}'
            config = sources.get(route) or {}
            workflow['workflow_at_revision'] = {'ref': sha, 'path': path, 'blob': config.get('sha'),
                                                'metadata': sources.routes.get(route)}
        arm['runs'][str(rid)] = workflow
        for job in sources.pages(f'{prefix}/actions/runs/{rid}/jobs?filter=all', 'jobs'):
            if job.get('run_id') == rid:
                jobs[str(int(job['id']))] = job

    # Check-run details can point to a real upstream Actions job that the head_sha
    # filter does not return, especially when the job belongs to a synthetic merge.
    detail_pattern = re.compile(r'https://github\.com/' + re.escape(repo) +
                                r'/actions/runs/([0-9]+)/job/([0-9]+)(?:[?#].*)?', re.I)
    for ref in sorted(refs):
        for chk in sources.pages(f'{prefix}/commits/{ref}/check-runs?filter=all', 'check_runs'):
            item = {'ref': ref, 'id': chk['id'], 'url': chk.get('details_url'), 'name': chk.get('name'),
                    'app': (chk.get('app') or {}).get('slug'), 'status': chk.get('status'),
                    'conclusion': chk.get('conclusion')}
            arm['checks'].append(item)
            m = detail_pattern.fullmatch(item['url'] or '')
            if item['app'] == 'github-actions' and chk.get('head_sha') == ref and m:
                linked.append((item, int(m[1]), int(m[2])))
        for status in sources.pages(f'{prefix}/commits/{ref}/statuses'):
            arm['statuses'].append({'ref': ref, 'id': status['id'], 'context': status.get('context'),
                                    'state': status.get('state'), 'url': status.get('target_url')})
        for run in sources.pages(f'{prefix}/actions/runs?head_sha={ref}', 'workflow_runs'):
            if run.get('head_sha') == ref and upstream(run):
                add_run(run)
    for item, rid, jid in linked:
        if str(jid) in jobs and jobs[str(jid)].get('run_id') == rid:
            item['lookup'] = 'upstream_run_listing'
            continue
        job = sources.get(f'{prefix}/actions/jobs/{jid}') or {}
        run = runs.get(rid) or sources.get(f'{prefix}/actions/runs/{rid}') or {}
        check_url = f"https://api.github.com/{prefix}/check-runs/{item['id']}"
        if not (run.get('id') == rid and upstream(run) and job.get('id') == jid and job.get('run_id') == rid
                and (job.get('check_run_url') or '').casefold() == check_url.casefold()):
            item['lookup'] = 'unverified_link'
            continue
        item['lookup'] = 'verified_linked_job'
        add_run(run)
        jobs[str(jid)] = job
    return jobs


def checked_workflow(sources, prefix, workflow, job, actual_sha, expected_tree):
    """Use workflow defaults only when the defining run revision matches the tested tree."""
    at_revision = workflow.get('workflow_at_revision') or {}
    if not at_revision.get('metadata'):
        return {}
    head = workflow.get('head_sha')
    event = workflow.get('event')
    if event == 'push':
        if head != actual_sha and (not expected_tree or tree(sources,prefix,head) != expected_tree):
            return {}
    elif event == 'pull_request':
        actual = sources.get(f'{prefix}/git/commits/{actual_sha}') or {}
        parents = {p.get('sha') for p in actual.get('parents',[])}
        if len(parents) != 2 or head not in parents:
            return {}
    else:
        return {}
    route = f'{prefix}/contents/{quote(at_revision["path"],safe="/")}?ref={at_revision["ref"]}'
    cfg = sources.get(route) or {}
    try:
        data = base64.b64decode(''.join(cfg['content'].split()),validate=True)
    except (ValueError, KeyError, binascii.Error):
        return {}
    if cfg.get('encoding') != 'base64' or hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest() != cfg.get('sha'):
        return {}
    return workflow_directories(workflow_document(data), job.get('name'))


def capture_arm(repo, side, sha, components, opening, sources):
    prefix = f'repos/{repo}'
    arm = {'revision': sha, 'runs': {}, 'jobs': {}, 'checks': [], 'statuses': [],
           'components': {c: {'status': 'unverified', 'job_ids': [], 'other_observed_paths': []} for c in components}}
    if not SHA.fullmatch(sha or ''):
        arm['identity'] = 'missing_revision'
        return arm
    expected = tree(sources, prefix, sha)
    arm['tree'] = expected
    refs = {sha}
    number = opening.get('number')
    if side == 'candidate' and number:
        pull = sources.get(f'{prefix}/pulls/{int(number)}') or {}
        if (pull.get('head') or {}).get('sha') == sha:
            merge = pull.get('merge_commit_sha')
            if SHA.fullmatch(merge or ''):
                refs.add(merge)
    elif side == 'parent':
        for pr in sources.pages(f'{prefix}/commits/{sha}/pulls'):
            if pr.get('merge_commit_sha') == sha and pr.get('merged_at'):
                head = (pr.get('head') or {}).get('sha')
                if SHA.fullmatch(head or ''):
                    refs.add(head)
    arm['discovery_refs'] = sorted(refs)
    manifests = {c: manifest(sources, prefix, sha, c, opening, side) for c in components}
    jobs = discover_jobs(repo, refs, sha, sources, arm)
    for jid, job in jobs.items():
        info = {k: job.get(k) for k in ('id','run_id','run_attempt','head_sha','name','html_url','status','conclusion','steps')}
        arm['jobs'][jid] = info
        receipt, raw = sources.console(repo, job)
        info['log'] = receipt
        if raw is None:
            continue
        lines = [STAMP.sub('', ANSI.sub('', x)).strip() for x in raw.decode('utf-8-sig',errors='replace').splitlines()]
        checkouts, unsafe = checkout(lines, repo)
        info['checkouts'] = checkouts
        match = False
        if not unsafe and checkouts:
            actual = checkouts[0]['sha']
            match = actual == sha or bool(expected and tree(sources, prefix, actual) == expected)
        info['checkout_verified'] = match
        workflow = arm['runs'].get(str(job.get('run_id')), {})
        directories = checked_workflow(sources,prefix,workflow,job,actual,expected) if match else {}
        info['test_steps'] = test_blocks(lines, repo, directories)
        if not match or not opening.get('identity_verified') or opening.get('ambiguous_shared_locks'):
            continue
        for component, pkg in manifests.items():
            finding = arm['components'][component]
            for step in info['test_steps']:
                if step['command_line'] <= checkouts[0]['line']:
                    continue
                paths = {item['path'] for item in step['directories']}
                if len(paths) == 1 and component not in paths:
                    finding['other_observed_paths'] = sorted(set(finding['other_observed_paths']) | paths)
                    if finding['status'] != 'observed':
                        finding['status'] = 'other_test_directory_observed'
                if paths == {component} and step['banner'] == f"> {pkg.get('name')}@{pkg.get('version')} test" and (
                        step['script'] == (pkg.get('scripts') or {}).get('test')):
                    finding['status'] = 'observed'
                    if jid not in finding['job_ids']:
                        finding['job_ids'].append(jid)
    return arm


def capture_ci(repo, case_dir, opening, api):
    """Return and atomically publish current evidence; older observations and raw consoles survive retries."""
    if not REPO.fullmatch(repo):
        raise ValueError('Invalid upstream repository name')
    root = Path(case_dir) / 'ci'
    sources = Sources(root, api)
    components = sorted(set(opening.get('changed_components') or []))
    arms = {side: capture_arm(repo, side, opening.get(key), components, opening, sources)
            for side, key in [('parent', 'parent_sha'), ('candidate','candidate_sha')]}
    coverage = {}
    for component in components:
        sides = {side: value['components'][component]['status'] for side,value in arms.items()}
        coverage[component] = {'sides': sides, 'status': 'observed_both' if all(s == 'observed' for s in sides.values()) else 'needs_review'}
    jobs = [job for arm in arms.values() for job in arm['jobs'].values()]
    unavailable = sum(j['log']['status'] in {'unavailable','empty'} for j in jobs)
    pending = sum(j['log']['status'] == 'pending' for j in jobs)
    state = 'awaiting_evidence'
    if sources.errors or unavailable:
        state = 'partial'
    elif pending or any(r['status'] != 'completed' for a in arms.values() for r in a['runs'].values()):
        state = 'ci_pending'
    elif coverage and all(c['status'] == 'observed_both' for c in coverage.values()):
        state = 'component_tests_observed'
    elif jobs:
        state = 'needs_scope_review'
    at = utc_now()
    record = {'captured_at': at,'repo':repo, 'state':state,'components':coverage,'arms':arms,
              'saved_logs':sum(j['log']['status']=='saved' for j in jobs),
              'unavailable_logs':unavailable,'pending_jobs':pending,
              'errors':sources.errors,'metadata_routes':sources.routes}
    raw = json_bytes(record)
    atomic_write(root / 'observations' / (at.replace(':','-')+'.json'), raw)
    atomic_write(root / 'latest.json', raw)
    return record
