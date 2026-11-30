import json
import pathlib
import tempfile
import unittest

from cloudlab.ops import run


EXAMPLES = pathlib.Path(__file__).resolve().parents[1] / 'examples'


class PublicCommandTests(unittest.TestCase):
    def case(self, index, kind):
        return json.loads((EXAMPLES / f'{index}-{kind}.json').read_text(encoding='utf-8'))

    def test_grant_scope_failure_is_persisted_denial(self):
        with tempfile.TemporaryDirectory() as folder:
            db = str(pathlib.Path(folder) / 'grants.sqlite')
            self.assertEqual(run('debug-grant', db, self.case(1, 'normal'))['outcome'], 'active')
            bad = self.case(1, 'failure')
            bad['grant']['grant_id'] = 'other-grant'
            self.assertEqual(run('debug-grant', db, bad)['outcome'], 'denied')

    def test_rebuilt_pod_cannot_start_old_grant(self):
        with tempfile.TemporaryDirectory() as folder:
            result = run('debug-session', str(pathlib.Path(folder) / 'session.sqlite'),
                         self.case(2, 'failure'))
            self.assertEqual(result['outcome'], 'denied')
            self.assertIn('Pod was replaced', result['reason'])

    def test_missing_segment_changes_seal_result(self):
        with tempfile.TemporaryDirectory() as folder:
            normal = run('debug-evidence', str(pathlib.Path(folder) / 'normal.sqlite'),
                         self.case(3, 'normal'))
            failed = run('debug-evidence', str(pathlib.Path(folder) / 'failed.sqlite'),
                         self.case(3, 'failure'))
            self.assertEqual(normal['outcome'], 'sealed')
            self.assertEqual(failed['outcome'], 'incomplete')


if __name__ == '__main__':
    unittest.main()
