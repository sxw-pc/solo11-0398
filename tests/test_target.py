import sqlite3
import unittest
from cloudlab.authorization import GrantBook
from cloudlab.sessions import SessionBook, SessionError
from cloudlab.target import TargetBook, TargetError


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.grants = GrantBook(self.db)
        self.sessions = SessionBook(self.db, self.grants)
        self.target = TargetBook(self.db, self.sessions)
        self.target.create('p', 1, 'app', {'/a': '1', '/b': '2'}, {'/link': '/a'})

    def tearDown(self):
        self.db.close()

    def start(self, sid, command, writable=True):
        self.grants.issue(dict(grant_id=sid, version=1, namespace='test', pod_uid='p',
                               commands=[command], containers=['app'], starts_at=1, expires_at=20),
                          dict(namespaces=['test'], pod_uid='p', commands=['read', 'write', 'rename', 'rebind'],
                               containers=['app'], max_duration=30), 1)
        return self.sessions.start(dict(session_id=sid, grant_id=sid, grant_version=1, container='app',
                                        command=command, writable=writable),
                                   dict(uid='p', restart_epoch=1, phase='Running', containers=['app']), 2)

    def test_write_changes_real_alias_target(self):
        self.start('s', 'write')
        result = self.target.execute('s', 'e', 'write', '/link', 'changed')
        self.assertEqual(result['trace'], ['/link', '/a'])
        self.assertEqual(self.target.inspect('p', 'app')[0]['value'], 'changed')

    def test_duplicate_effect_does_not_write_twice(self):
        self.start('s', 'write')
        first = self.target.execute('s', 'e', 'write', '/a', '3')
        self.assertEqual(first, self.target.execute('s', 'e', 'write', '/a', '3'))
        self.assertEqual(self.target.inspect('p', 'app')[0]['revision'], 2)
        with self.assertRaises(TargetError):
            self.target.execute('s', 'e', 'write', '/b', '3')

    def test_existing_writer_is_still_container_exclusive(self):
        self.start('s', 'write')
        with self.assertRaises(SessionError):
            self.start('t', 'write')

    def test_stop_fences_new_effect_but_preserves_old_receipt(self):
        self.start('s', 'write')
        receipt = self.target.execute('s', 'e', 'write', '/a', '3')
        self.sessions.stop('s', 3, 'done')
        self.assertEqual(receipt, self.target.execute('s', 'e', 'write', '/a', '3'))
        with self.assertRaises(TargetError):
            self.target.execute('s', 'f', 'write', '/a', '4')

    def test_rebind_then_native_read_observes_new_inode(self):
        self.start('s', 'rebind')
        self.target.execute('s', 'e', 'rebind', '/link', '/b')
        self.sessions.stop('s', 3, 'done')
        self.start('r', 'read', False)
        self.assertEqual(self.target.execute('r', 'f', 'read', '/link')['before'], '2')

    def test_rename_does_not_retarget_symbolic_link(self):
        self.start('s', 'rename')
        self.target.execute('s', 'e', 'rename', '/a', '/moved')
        self.sessions.stop('s', 3, 'done')
        self.start('r', 'read', False)
        with self.assertRaises(TargetError):
            self.target.execute('r', 'f', 'read', '/link')
        self.assertEqual(self.target.execute('r', 'g', 'read', '/moved')['before'], '1')

    def test_consumed_command_and_target_epoch_are_enforced(self):
        self.start('s', 'read', False)
        with self.assertRaises(TargetError):
            self.target.execute('s', 'e', 'write', '/a', '3')
        self.db.execute('UPDATE target_instances SET epoch=2 WHERE uid=?', ('p',))
        with self.assertRaises(TargetError):
            self.target.execute('s', 'f', 'read', '/a')

    def test_revocation_prevents_new_effect_even_before_close_projection(self):
        self.start('s', 'write')
        receipt = self.target.execute('s', 'e', 'write', '/a', '3')
        self.grants.revoke('s', 1, 3, 'withdrawn')
        with self.assertRaises(TargetError):
            self.target.execute('s', 'f', 'write', '/a', '4')
        self.assertEqual(receipt, self.target.execute('s', 'e', 'write', '/a', '3'))
