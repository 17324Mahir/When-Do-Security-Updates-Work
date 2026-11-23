import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr
import io

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import prospective_watch as watch
from prospective_discovery import DiscoveryIncomplete

A = 'a/example'
B = 'b/example'
LAUNCH = '2026-11-23T06:00:00Z'
FIRST = '2026-11-23T07:00:00Z'
SECOND = '2026-11-23T08:00:00Z'
THIRD = '2026-11-23T09:00:00Z'


class WatchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.data = root / 'prospective'
        self.work = root / 'work.md'
        self.work.write_text('# Existing work\n\nEarlier results.\n')
        for name, value in [('DATA', self.data), ('WORK_LIST', self.work)]:
            patcher = patch.object(watch, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.proto = {'repositories': [A, B], 'opened_from_inclusive': LAUNCH, 'overlap_hours': 24}
        self.pr = {'repo': A, 'number': 19, 'title': 'first description', 'created_at': LAUNCH,
                   'url': 'https://github.com/a/example/pull/19', 'observed_at': FIRST}
        self.case = self.data / 'cases/a/example/19'
        self.calls = []

    def opening(self, repo, pr, case, api):
        self.assertEqual(pr['title'], 'first description')
        return {'screen': 'needs_review', 'parent_sha': '1'*40, 'candidate_sha': '2'*40,
                'changed_components': ['docs'], 'reason': 'Verify indirect path.',
                'artifacts': [{'side': s, 'path': 'docs/package-lock.json'} for s in ('parent','candidate')]}

    def ci(self, repo, case, opening, api):
        self.calls.append((repo, opening['number']))
        result = {'state': 'ci_pending', 'arms': {'parent': {'jobs': {'1': {'log': {'status': 'saved'}}}}},
                  'components': {'docs': {'status': 'needs_review'}}}
        watch.save(case / 'ci/latest.json', result)
        return result

    def run_poll(self, until, discover, opening=None):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return watch.poll(self.proto, discover, DiscoveryIncomplete, opening or self.opening, self.ci, None, until)

    def test_partial_retry_first_observation_and_no_duplicate(self):
        def partial(repos, since, until):
            raise DiscoveryIncomplete([self.pr], [A], {B: 'temporary outage'})
        self.assertEqual(self.run_poll(FIRST, partial), 1)
        self.assertNotIn('complete_until', watch.read(self.data / 'poll_state.json'))
        def recover(repos, since, until):
            self.assertEqual(since, LAUNCH)
            return [dict(self.pr, title='edited description', observed_at=SECOND)]
        self.assertEqual(self.run_poll(SECOND, recover), 0)
        self.assertEqual(watch.read(self.case / 'first_seen.json'), self.pr)
        self.assertEqual(watch.read(self.data / 'poll_state.json')['complete_until'], SECOND)
        status = watch.read(self.data / 'status.json')
        self.assertEqual((status['openings'], status['eligible'], status['awaiting_eligibility']), (1, 0, 1))
        self.assertEqual((status['cases_with_paired_lockfiles'], status['cases_with_both_ci_consoles']), (1, 0))
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.work.read_text().count(watch.START_MARKER), 1)
        self.assertIn('Earlier results.', self.work.read_text())

    def test_evidence_failure_preserves_case_and_retries_after_discovery_watermark(self):
        def unavailable(*_):
            raise RuntimeError('temporary capture failure')
        self.assertEqual(self.run_poll(FIRST, lambda *_: [self.pr], unavailable), 1)
        self.assertEqual(watch.read(self.data / 'poll_state.json')['complete_until'], FIRST)
        self.assertEqual(self.run_poll(SECOND, lambda *_: []), 0)
        self.assertFalse(watch.read(self.case / 'tracking.json').get('error'))
        self.assertEqual(len(self.calls), 1)

    def test_exclusion_and_invalid_decisions_do_not_create_labels(self):
        self.run_poll(FIRST, lambda *_: [self.pr])
        watch.save(self.case / 'review.json', {'eligibility':'eligible', 'outcome':'success'})
        self.assertEqual(self.run_poll(SECOND, lambda *_: []), 1)
        stats = watch.read(self.data / 'status.json')
        self.assertEqual((stats['eligible'], stats['case_errors']), (0, 1))
        watch.save(self.case / 'review.json', {'eligibility':'excluded', 'evidence':['first_seen.json'],
                                               'reason':'Routine update without a public security target.'})
        self.assertEqual(self.run_poll(THIRD, lambda *_: []), 0)
        self.assertEqual(watch.read(self.data / 'status.json')['excluded'], 1)
        self.assertEqual(watch.read(self.data / 'status.json')['case_errors'], 0)
        self.assertEqual(len(self.calls), 1)


if __name__ == '__main__':
    unittest.main()
