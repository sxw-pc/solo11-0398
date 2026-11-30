import sqlite3
import unittest
from cloudlab.authorization import AuthorizationError
from cloudlab.bundles import BundleBook
from cloudlab.sessions import SessionBook
from cloudlab.evidence import EvidenceBook


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.book = BundleBook(self.db)
        self.sessions = SessionBook(self.db, self.book)
        self.evidence = EvidenceBook(self.db, self.sessions)
        self.policy = dict(namespaces=['test'], pod_uid='p', commands=['read', 'write'],
                           containers=['a', 'b'], max_duration=20)
        self.bundle = self.book.issue_bundle('choice', 'test', 'p',
                                             [('read', 'a'), ('write', 'b')],
                                             0, 10, self.policy, 0)

    def tearDown(self):
        self.db.close()

    def start(self, alternative, sid):
        return self.sessions.start(dict(session_id=sid, grant_id=alternative['grant_id'],
                                        grant_version=1, command=alternative['command'],
                                        container=alternative['container'], writable=False),
                                   dict(uid='p', restart_epoch=1, phase='Running', containers=['a', 'b']), 1)

    def test_exact_scope_and_one_actual_session(self):
        a, b = self.bundle['alternatives']
        self.start(a, 's')
        with self.assertRaises(AuthorizationError):
            self.book.consume(b['grant_id'], 1, 't', 1, b['command'], b['container'], 'p')
        self.assertEqual(self.book.inspect_bundle('choice')['spent_by'], 's')

    def test_unrequested_cross_pair_cannot_consume(self):
        a = self.bundle['alternatives'][0]
        with self.assertRaises(AuthorizationError):
            self.book.consume(a['grant_id'], 1, 's', 1, 'write', 'a', 'p')
        self.assertIsNone(self.book.inspect_bundle('choice')['spent_by'])

    def test_pair_revocation_does_not_revoke_other_alternative(self):
        self.book.revoke_pair('choice', 'read', 'a', 2, 'read withdrawn')
        a, b = self.bundle['alternatives']
        self.assertEqual(self.book.get(a['grant_id'], 1).status, 'revoked')
        self.assertEqual(self.book.get(b['grant_id'], 1).status, 'active')

    def test_real_session_output_attributed_after_pair_revocation(self):
        a = self.bundle['alternatives'][0]
        self.start(a, 's')
        self.book.revoke_pair('choice', 'read', 'a', 2, 'withdrawn')
        self.sessions.close_revoked(a['grant_id'], 1, 2)
        self.evidence.append('s', 1, 3, 'late execution evidence')
        self.assertEqual(self.evidence.seal('s', 1).status, 'violating')

    def test_repeated_issue_preserves_mapping_and_changed_bundle_rejected(self):
        again = self.book.issue_bundle('choice', 'test', 'p', [('write', 'b'), ('read', 'a')],
                                      0, 10, self.policy, 0)
        self.assertEqual(again, self.bundle)
        with self.assertRaises(AuthorizationError):
            self.book.issue_bundle('choice', 'test', 'p', [('read', 'b')], 0, 10, self.policy, 0)

    def test_invalid_choice_does_not_issue_partial_bundle(self):
        with self.assertRaises(AuthorizationError):
            self.book.issue_bundle('bad', 'test', 'p', [('read', 'a'), ('erase', 'b')],
                                    0, 10, self.policy, 0)
        self.assertIsNone(self.db.execute('SELECT * FROM debug_bundles WHERE bundle=?', ('bad',)).fetchone())
