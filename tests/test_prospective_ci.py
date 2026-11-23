"""Revision identity, scope and incremental log retention in the prospective collector."""
import base64
import gzip
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from prospective_ci import capture_ci, test_blocks, workflow_directories

PARENT, TIP, MERGE = 'a' * 40, 'b' * 40, 'c' * 40
REPO = 'sample/tool'
OPEN = dict(number=7, parent_sha=PARENT, candidate_sha=TIP, changed_components=['docs'], identity_verified=True)
DOCS = dict(name='@sample/docs', version='1.0.0', scripts={'test':'vitest run'})


def blob(data):
    raw = json.dumps(data).encode()
    return {'sha': hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest(),
            'encoding':'base64', 'content': base64.b64encode(raw).decode()}


class Fixture:
    def __init__(self):
        self.log_calls = []
        self.pending = False
        self.missing = False
        self.wrong = False
        self.merge = False
        self.inaccessible = False
        self.same_tree = False
        self.reverse = False

    def __call__(self, route):
        url = urlsplit(route)
        p = url.path.removeprefix(f'repos/{REPO}/'); q = parse_qs(url.query)
        if p.startswith('git/commits/'):
            sha = p.split('/')[-1]
            tree = TIP if self.same_tree and sha == MERGE else sha
            return {'sha':sha, 'tree':{'sha':tree}}
        if p.startswith('contents/'):
            return blob(DOCS)
        if p == 'pulls/7':
            return {'head':{'sha':TIP}, 'merge_commit_sha':MERGE if self.merge else None}
        if p.endswith('/pulls') or p.endswith('/statuses'):
            return []
        if p.endswith('/check-runs'):
            if self.inaccessible:
                raise RuntimeError('unavailable')
            return {'check_runs':[]}
        if p == 'actions/runs':
            ref = q['head_sha'][0]
            if ref==MERGE:
                return {'workflow_runs':[]}
            id_ = 1 if ref==PARENT else 2
            return {'workflow_runs':[{'id':id_, 'head_sha':ref, 'repository':{'full_name':REPO},
                                      'path':'.github/workflows/ci.yml','conclusion':'success','status':'completed'}]}
        if p.startswith('actions/runs/') and p.endswith('/jobs'):
            rid = int(p.split('/')[2])
            assert q['filter']==['all']
            return {'jobs':[{'id':rid*10, 'run_id':rid, 'run_attempt':1,
                             'status':'in_progress' if rid==2 and self.pending else 'completed',
                             'conclusion':'success','steps':[]}]}
        raise AssertionError(route)

    def raw(self, route):
        jid = int(route.split('/')[-2]); self.log_calls.append(jid)
        if self.missing and jid == 20:
            raise RuntimeError('temporarily unavailable')
        sha = PARENT if jid == 10 else MERGE if self.merge else TIP
        path = '' if self.wrong and jid==20 else '/docs'
        banner = '> @sample/docs@1.0.0 test' if path else '> sample-tool@2.1.0 test'
        console = [
            '##[group]Run actions/checkout@v4', 'Syncing repository: sample/tool',
            '[command]/usr/bin/git log -1 --format=%H', sha,
            '##[group]Run npm test', '##[endgroup]',banner,'> vitest run',
            'RUN  v3.1.0 /home/runner/work/tool/tool'+path,'Tests  3 passed (3)']
        if self.reverse:
            console.append('##[group]Run gh pr checkout 42')
        return '\n'.join(console).encode()


class LinkedCheckFixture(Fixture):
    def __init__(self, wrong_check=False, foreign=False):
        super().__init__()
        self.direct = []
        self.wrong_check = wrong_check
        self.foreign = foreign
        self.same_tree = True

    def __call__(self, route):
        url = urlsplit(route)
        p = url.path.removeprefix(f'repos/{REPO}/')
        if p == f'commits/{TIP}/check-runs':
            target = 'other/tool' if self.foreign else REPO
            return {'check_runs':[{'id':777,'head_sha':TIP,'app':{'slug':'github-actions'},
                     'details_url':f'https://github.com/{target}/actions/runs/2/job/20'}]}
        if p == 'actions/runs' and parse_qs(url.query)['head_sha']==[TIP]:
            return {'workflow_runs':[]}
        if p in {'actions/jobs/20','actions/runs/2'}:
            self.direct.append(p)
            if p=='actions/runs/2':
                return {'id':2,'repository':{'full_name':REPO},'head_sha':MERGE,'status':'completed'}
            check = 998 if self.wrong_check else 777
            return {'id':20,'run_id':2,'run_attempt':1,'status':'completed','conclusion':'success',
                    'check_run_url':f'https://api.github.com/repos/{REPO}/check-runs/{check}'}
        return super().__call__(route)

    def raw(self, route):
        raw = super().raw(route)
        return raw.replace(TIP.encode(),MERGE.encode()) if '/20/' in route else raw


class ProspectiveCITests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.case = Path(tmp.name)
        self.api = Fixture()

    def capture(self, opening=OPEN):
        return capture_ci(REPO, self.case, opening, self.api)

    def test_records_both_arms_and_verifies_cached_log(self):
        result = self.capture()
        self.assertEqual(result['components']['docs']['status'], 'observed_both')
        self.assertEqual(result['state'], 'component_tests_observed')
        self.assertEqual(result['saved_logs'],2)
        for arm in result['arms'].values():
            job = next(iter(arm['jobs'].values()))
            receipt = job['log']
            data = gzip.decompress((self.case/'ci'/receipt['path']).read_bytes())
            self.assertEqual(receipt['sha256'], hashlib.sha256(data).hexdigest())
            finding = job['test_steps'][0]
            self.assertIn(finding['banner'].encode(),data)
            self.assertEqual(finding['directories'][0]['path'],'docs')
        self.capture()
        self.assertCountEqual(self.api.log_calls,[10,20])
        self.assertEqual(len(list((self.case/'ci'/'observations').glob('*.json'))),2)

    def test_root_tests_do_not_verify_a_nested_component(self):
        self.api.wrong = True
        result = self.capture()
        self.assertEqual(result['components']['docs']['status'],'needs_review')
        self.assertEqual(result['arms']['candidate']['components']['docs']['other_observed_paths'],['.'])
        self.assertEqual(result['components']['docs']['sides']['candidate'],'other_test_directory_observed')

    def test_missing_and_pending_retry_then_recover(self):
        self.api.pending = True
        self.assertEqual(self.capture()['state'],'ci_pending')
        self.api.pending = False
        self.api.missing = True
        self.assertEqual(self.capture()['unavailable_logs'],1)
        self.api.missing = False
        self.assertEqual(self.capture()['saved_logs'],2)
        self.assertCountEqual(self.api.log_calls,[10,20,20])

    def test_synthetic_checkout_requires_matching_tree(self):
        self.api.merge = True
        self.assertEqual(self.capture()['components']['docs']['status'],'needs_review')
        self.api.same_tree = True
        self.assertEqual(self.capture()['components']['docs']['status'],'observed_both')

    def test_redirection_or_unverified_opening_keeps_scope_unverified(self):
        self.api.reverse = True
        self.assertEqual(self.capture()['components']['docs']['status'],'needs_review')
        self.assertEqual(self.capture(dict(OPEN, identity_verified=False))['state'],'needs_scope_review')

    def test_missing_metadata_and_ambiguous_workspace_remain_explicit(self):
        self.api.inaccessible = True
        result = self.capture(dict(OPEN, ambiguous_shared_locks=['package-lock.json']))
        self.assertEqual(result['state'],'partial')
        self.assertEqual(result['components']['docs']['status'],'needs_review')
        self.assertTrue(any('check-runs' in e['route'] for e in result['errors']))

    def test_check_link_discovers_missing_upstream_run_and_real_checkout(self):
        self.api = LinkedCheckFixture()
        case = self.capture()
        self.assertCountEqual(self.api.direct, ['actions/jobs/20', 'actions/runs/2'])
        self.assertEqual(case['arms']['candidate']['checks'][0]['lookup'], 'verified_linked_job')
        self.assertEqual(case['components']['docs']['status'], 'observed_both')
        self.api.same_tree = False
        self.assertEqual(self.capture()['components']['docs']['status'], 'needs_review')

    def test_other_repo_or_unrelated_check_never_supplies_a_console(self):
        for kwargs in ({'foreign': True}, {'wrong_check': True}):
            with self.subTest(**kwargs):
                self.api = LinkedCheckFixture(**kwargs)
                arm = self.capture()['arms']['candidate']
                self.assertNotIn('20', arm['jobs'])
                self.assertNotIn(20, self.api.log_calls)
                if self.api.foreign:
                    self.assertFalse(self.api.direct)
                else:
                    self.assertEqual(arm['checks'][0]['lookup'], 'unverified_link')

    def test_gone_and_forbidden_consoles_remain_distinct_from_pending(self):
        class DownloadError(RuntimeError):
            def __init__(self, status):
                self.status = status
        for status, reason in [(403, 'provider_denied_access'), (410, 'provider_reports_gone')]:
            with self.subTest(status=status):
                def inaccessible(route):
                    raise DownloadError(status)
                self.api.raw = inaccessible
                record = self.capture()
                log = record['arms']['candidate']['jobs']['20']['log']
                self.assertEqual(log['http_status'], status)
                self.assertEqual(log['reason'], reason)
                self.assertEqual(log['status'], 'unavailable')
                self.assertEqual(record['pending_jobs'], 0)
                self.assertEqual(record['state'], 'partial')

    def test_prefix_requires_corroborated_cwd_and_an_executed_nonempty_suite(self):
        for runner, summary in [('jest', 'Tests: 3 passed, 3 total'), ('mocha','3 passing (12ms)'),
                                ('node --test','# pass 3'), ('vitest run','Tests  3 passed (3)')]:
            with self.subTest(runner=runner):
                lines = ['##[group]Run npm --prefix ./docs run test', '##[endgroup]',
                         '> @sample/docs@1.0.0 test', '> '+runner, summary,
                         'npm verbose cwd /home/runner/work/tool/tool']
                step = test_blocks(lines,REPO)[0]
                self.assertEqual(step['directories'][0]['path'],'docs')
                self.assertEqual(step['directories'][0]['basis'],'npm_invocation_directory')
                self.assertEqual(test_blocks(lines[:-1],REPO)[0]['directories'],[])
                self.assertEqual(test_blocks([x.replace(summary,'# pass 0') for x in lines],REPO),[])
                self.assertEqual(test_blocks([x.replace(summary,'Test Suites: 1 passed') for x in lines],REPO),[])
                lines[-1] += '/subproject'
                self.assertEqual(test_blocks(lines,REPO)[0]['directories'][0]['path'],'subproject/docs')

    def test_rejects_ambiguous_or_escaping_prefixes(self):
        for token in ('/docs','../docs','./docs/../lib','--workspace','$DIR','docs/;ls','docs//other'):
            with self.subTest(prefix=token):
                lines = ['##[group]Run npm --prefix '+token+' test','> @sample/docs@1.0.0 test',
                         '> jest','Tests: 2 passed, 2 total','npm verbose cwd /home/runner/work/tool/tool']
                self.assertEqual(test_blocks(lines, REPO),[])

    def test_prefix_corroborated_by_checked_workflow_and_package_banner(self):
        command='npm --prefix docs test'
        yaml_text = ('name: Integration\non: push\njobs:\n  suite:\n    runs-on: ubuntu-latest\n'
                     '    steps:\n      - uses: actions/checkout@v4\n      - run: '+command+'\n')
        class PrefixFixture(Fixture):
            def __call__(self, route):
                if '/contents/.github/' in route:
                    data = yaml_text.encode()
                    return {'sha': hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest(),
                            'encoding':'base64','content':base64.b64encode(data).decode()}
                result = super().__call__(route)
                for run in result.get('workflow_runs',[]) if isinstance(result,dict) else []:
                    run['event']='push'
                for job in result.get('jobs',[]) if isinstance(result,dict) else []:
                    job['name']='suite'
                if '/contents/docs/package.json' in route:
                    return blob(dict(DOCS,scripts={'test':'jest'}))
                return result
            def raw(self, route):
                return (super().raw(route).replace(b'[command]/usr/bin/git log -1',(
                    b'[command]/usr/bin/git config --global --add safe.directory /home/runner/work/tool/tool\n'
                    b'[command]/usr/bin/git log -1')).replace(b'Run npm test',b'Run npm --prefix docs test')
                    .replace(b'> vitest run',b'> jest').replace(b'RUN  v3.1.0 /home/runner/work/tool/tool/docs',b'')
                    .replace(b'Tests  3 passed (3)',b'Tests: 3 passed, 3 total'))
        self.api = PrefixFixture()
        result = self.capture()
        self.assertEqual(result['components']['docs']['status'],'observed_both')
        evidence = result['arms']['candidate']['jobs']['20']['test_steps'][0]['directories'][0]
        self.assertEqual(evidence['basis'],'workflow_directory_and_checkout_root')
        self.assertEqual(evidence['path'],'docs')
        doc = {'jobs':{'suite':{'defaults':{'run':{'working-directory':'other'}},'steps':[{'run':command}]}}}
        self.assertEqual(workflow_directories(doc,'suite')[command],'other')
        doc['jobs']['suite']['steps'][0]['working-directory']='../outside'
        self.assertIsNone(workflow_directories(doc,'suite')[command])
