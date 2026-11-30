import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.authorization import GrantBook, AuthorizationError
from cloudlab.sessions import SessionBook, SessionError
from cloudlab.evidence import EvidenceBook, EvidenceError


class DebugLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = sqlite3.connect(str(pathlib.Path(self.tmp.name) / 'debug.sqlite'))
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.grants = GrantBook(self.db)
        self.sessions = SessionBook(self.db, self.grants)
        self.evidence = EvidenceBook(self.db, self.sessions)
        self.policy = dict(namespaces=['prod'], pod_uid='pod-7', commands=['read', 'inspect'],
                           containers=['app'], max_duration=30)
        self.request = dict(grant_id='g1', version=1, namespace='prod', pod_uid='pod-7',
                            commands=['read'], containers=['app'], starts_at=10, expires_at=30)
        self.pod = dict(uid='pod-7', restart_epoch=4, phase='Running', containers=['app'])
        self.session_request = dict(session_id='s1', grant_id='g1', grant_version=1,
                                    container='app', command='read', writable=True)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def issue_start(self):
        self.assertEqual(self.grants.issue(self.request, self.policy, now=12).status, 'active')
        return self.sessions.start(self.session_request, self.pod, now=13)

    def test_grant_scope_and_pod_uid_change_decision(self):
        bad = dict(self.request, grant_id='g2', pod_uid='pod-rebuilt')
        self.assertEqual(self.grants.issue(bad, self.policy, now=12).status, 'denied')
        self.assertEqual(self.grants.get('g2').reason, 'Pod UID differs from approved instance')
        allowed = self.grants.issue(self.request, self.policy, now=12)
        self.assertEqual(allowed.status, 'active')
        with self.assertRaises(AuthorizationError):
            self.grants.consume('g1', 1, 's1', 13, 'delete', 'app', 'pod-7')

    def test_one_time_grant_and_writer_arbitration(self):
        self.issue_start()
        second = dict(self.session_request, session_id='s2')
        with self.assertRaises(SessionError):
            self.sessions.start(second, self.pod, now=14)
        self.sessions.stop('s1', 15, 'operator finished')
        with self.assertRaises(SessionError):
            self.sessions.start(second, self.pod, now=16)
        self.assertEqual(self.grants.get('g1').status, 'active')

    def test_replacement_pod_fences_old_session(self):
        self.issue_start()
        rebuilt = dict(self.pod, uid='pod-8')
        with self.assertRaises(SessionError):
            self.sessions.resume('s1', rebuilt, now=15)
        self.assertEqual(self.sessions.get('s1').status, 'closed')
        self.assertIn('Pod UID changed', self.sessions.get('s1').reason)

    def test_restart_epoch_fences_resume(self):
        self.issue_start()
        restarted = dict(self.pod, restart_epoch=5)
        with self.assertRaises(SessionError):
            self.sessions.resume('s1', restarted, now=17)
        self.assertEqual(self.sessions.get('s1').status, 'closed')

    def test_missing_segment_cannot_be_sealed_complete(self):
        self.issue_start()
        self.evidence.append('s1', 1, 14, 'first')
        self.evidence.append('s1', 3, 15, 'third')
        result = self.evidence.seal('s1', 3)
        self.assertEqual(result.status, 'incomplete')
        self.assertEqual(result.missing, (2,))
        self.evidence.append('s1', 2, 16, 'second')
        self.assertEqual(self.evidence.seal('s1', 3).status, 'sealed')

    def test_revoke_closes_session_and_attributes_late_output(self):
        self.issue_start()
        self.grants.revoke('g1', 1, 16, 'operator revoked access')
        self.assertEqual(self.sessions.close_revoked('g1', 1, 16), ['s1'])
        self.evidence.append('s1', 1, 17, 'late output')
        result = self.evidence.seal('s1', 1)
        self.assertEqual(result.status, 'violating')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM audit_violations').fetchone()[0], 1)

    def test_same_segment_with_different_payload_rejected(self):
        self.issue_start()
        first = self.evidence.append('s1', 1, 14, 'a')
        self.assertEqual(self.evidence.append('s1', 1, 14, 'a'), first)
        with self.assertRaises(EvidenceError):
            self.evidence.append('s1', 1, 14, 'b')

    def test_grant_version_cannot_be_silently_reused(self):
        self.grants.issue(self.request, self.policy, 12)
        with self.assertRaises(AuthorizationError):
            self.grants.issue(dict(self.request, pod_uid='different'), self.policy, 12)


if __name__ == '__main__':
    unittest.main()
