import sqlite3
import unittest

from cloudlab.authorization import GrantBook
from cloudlab.sessions import SessionBook, SessionError
from cloudlab.target import TargetBook, TargetError


class ScopedWriterTests(unittest.TestCase):
    """Object-level occupancy for sessions that explicitly declare a scope.

    One container, three files (/a /b /c), three links (/link /alias /chain)
    and at most four concurrently active sessions. Sessions without a scope
    declaration keep the native container-wide exclusivity.
    """

    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.grants = GrantBook(self.db)
        self.sessions = SessionBook(self.db, self.grants)
        self.target = TargetBook(self.db, self.sessions)
        self.target.create('p', 1, 'app', {'/a': '1', '/b': '2', '/c': '3'},
                           {'/link': '/a', '/alias': '/a', '/chain': '/link'})
        self.pod = dict(uid='p', restart_epoch=1, phase='Running', containers=['app'])

    def tearDown(self):
        self.db.close()

    def start(self, sid, command, scope=None, writable=True):
        self.grants.issue(dict(grant_id=sid, version=1, namespace='test', pod_uid='p',
                               commands=[command], containers=['app'], starts_at=1, expires_at=20),
                          dict(namespaces=['test'], pod_uid='p',
                               commands=['read', 'write', 'rename', 'rebind'],
                               containers=['app'], max_duration=30), 1)
        request = dict(session_id=sid, grant_id=sid, grant_version=1,
                       container='app', command=command, writable=writable)
        if scope is not None:
            request['scope'] = scope
        return self.sessions.start(request, self.pod, 2)

    def entry(self, path):
        for row in self.target.inspect('p', 'app'):
            if row['path'] == path:
                return row
        raise AssertionError(f'entry {path} absent')

    def value(self, path):
        return self.entry(path)['value']

    def revision(self, path):
        return self.entry(path)['revision']

    def inode_of(self, path):
        inode, _ = self.target.resolve('p', 'app', path)
        return inode

    def test_disjoint_scoped_writers_are_concurrently_active(self):
        self.start('A', 'write', {'/link': 'follow'})
        self.start('B', 'write', {'/b': 'follow'})
        self.start('C', 'rebind', {'/link': 'pin'})
        self.start('D', 'write', {'/c': 'pin'})
        for sid in ('A', 'B', 'C', 'D'):
            self.assertEqual(self.sessions.get(sid).status, 'active')
        self.assertEqual(self.sessions.occupancy_of('A'), {'/link': ('inode', self.inode_of('/a'))})
        self.assertEqual(self.sessions.occupancy_of('C'), {'/link': ('entry', '/link')})
        first = self.target.execute('A', 'e1', 'write', '/link', 'A1')
        self.assertEqual(first['trace'], ['/link', '/a'])
        self.target.execute('B', 'e2', 'write', '/b', 'B1')
        self.target.execute('D', 'e3', 'write', '/c', 'D1')
        self.assertEqual((self.value('/a'), self.value('/b'), self.value('/c')), ('A1', 'B1', 'D1'))
        self.assertEqual(self.revision('/a'), 2)
        with self.assertRaises(SessionError):
            self.start('N', 'write')  # native writer still needs the whole container

    def test_alias_names_to_same_inode_conflict(self):
        self.start('A', 'write', {'/link': 'follow'})
        for alias in ('/a', '/alias', '/chain'):
            with self.assertRaises(SessionError):
                self.start('X' + alias[1:], 'write', {alias: 'follow'})
        self.sessions.stop('A', 3, 'done')
        self.assertEqual(self.sessions.occupancy_of('A'), {})
        self.start('E', 'write', {'/alias': 'follow'})  # released with the session

    def test_safe_rebind_transfers_follower_and_releases_old_inode(self):
        self.start('A', 'write', {'/link': 'follow'})
        self.start('B', 'write', {'/b': 'follow'})
        self.start('C', 'rebind', {'/link': 'pin'})
        self.target.execute('A', 'e1', 'write', '/link', 'A1')
        moved = self.target.execute('C', 'e2', 'rebind', '/link', '/c')
        self.assertEqual((moved['before'], moved['after']), ('/a', '/c'))
        self.assertEqual(self.entry('/link')['destination'], '/c')
        self.assertEqual(self.sessions.occupancy_of('A'), {'/link': ('inode', self.inode_of('/c'))})
        # A keeps writing through the same logical name and lands on /c
        second = self.target.execute('A', 'e3', 'write', '/link', 'A2')
        self.assertEqual(second['trace'], ['/link', '/c'])
        self.assertEqual(self.value('/c'), 'A2')
        self.assertEqual(self.revision('/c'), 2)
        self.assertEqual(self.value('/a'), 'A1')  # the move itself wrote nothing
        # /a occupancy was released to later legitimate writers
        self.start('H', 'write', {'/a': 'follow'})
        self.target.execute('H', 'e4', 'write', '/a', 'H1')
        self.assertEqual(self.revision('/a'), 3)
        # retargeting /link onto B's held inode is now rejected and A stays on /c
        with self.assertRaises(TargetError):
            self.target.execute('C', 'e5', 'rebind', '/link', '/b')
        self.assertEqual(self.entry('/link')['destination'], '/c')
        self.assertEqual(self.sessions.occupancy_of('A'), {'/link': ('inode', self.inode_of('/c'))})
        # B still exclusively holds /b
        self.assertEqual(self.sessions.occupancy_of('B'), {'/b': ('inode', self.inode_of('/b'))})
        with self.assertRaises(SessionError):
            self.start('I', 'write', {'/b': 'follow'})

    def test_rebind_into_held_inode_rejected_without_side_effects(self):
        self.start('A', 'write', {'/link': 'follow'})
        self.start('B', 'write', {'/b': 'follow'})
        self.start('C', 'rebind', {'/link': 'pin'})
        with self.assertRaises(TargetError):
            self.target.execute('C', 'e1', 'rebind', '/link', '/b')
        # no half update: link, occupancies and values are all unchanged
        self.assertEqual(self.entry('/link')['destination'], '/a')
        self.assertEqual(self.sessions.occupancy_of('A'), {'/link': ('inode', self.inode_of('/a'))})
        self.assertEqual(self.sessions.occupancy_of('B'), {'/b': ('inode', self.inode_of('/b'))})
        # resending the rejected request is rejected again and releases nobody
        with self.assertRaises(TargetError):
            self.target.execute('C', 'e1', 'rebind', '/link', '/b')
        self.assertEqual(self.sessions.occupancy_of('A'), {'/link': ('inode', self.inode_of('/a'))})
        self.assertEqual(self.sessions.occupancy_of('B'), {'/b': ('inode', self.inode_of('/b'))})
        self.target.execute('A', 'e2', 'write', '/link', 'A1')
        self.target.execute('B', 'e3', 'write', '/b', 'B1')
        self.assertEqual((self.value('/a'), self.value('/b')), ('A1', 'B1'))
        # the rejection recorded no effect: the same id is still usable
        moved = self.target.execute('C', 'e1', 'rebind', '/link', '/c')
        self.assertEqual(moved['after'], '/c')
        # the follow contract was not silently pinned: A transfers to /c
        self.target.execute('A', 'e4', 'write', '/link', 'A2')
        self.assertEqual(self.value('/c'), 'A2')

    def test_follow_contract_rejects_rebind_into_held_inode(self):
        self.start('A', 'write', {'/link': 'follow'})
        self.start('B', 'write', {'/b': 'follow'})
        self.start('C', 'rebind', {'/link': 'pin'})
        with self.assertRaises(TargetError):
            self.target.execute('C', 'e1', 'rebind', '/link', '/b')
        self.assertEqual(self.entry('/link')['destination'], '/a')

    def test_pin_contract_allows_same_rebind_and_keeps_original_inode(self):
        self.start('A', 'write', {'/link': 'pin'})
        self.start('B', 'write', {'/b': 'follow'})
        self.start('C', 'rebind', {'/link': 'pin'})
        moved = self.target.execute('C', 'e1', 'rebind', '/link', '/b')
        self.assertEqual(moved['after'], '/b')
        self.assertEqual(self.entry('/link')['destination'], '/b')
        # A pinned the physical object behind /link at start: still writes /a
        result = self.target.execute('A', 'e2', 'write', '/link', 'A9')
        self.assertEqual(result['inode'], self.inode_of('/a'))
        self.assertEqual(self.value('/a'), 'A9')
        self.assertEqual(self.value('/b'), '2')
        self.target.execute('B', 'e3', 'write', '/b', 'B1')
        self.assertEqual(self.value('/b'), 'B1')

    def test_rebind_checks_indirect_followers_in_longer_chains(self):
        self.start('A', 'write', {'/chain': 'follow'})  # /chain -> /link -> /a
        self.start('B', 'write', {'/b': 'follow'})
        self.start('C', 'rebind', {'/link': 'pin'})
        with self.assertRaises(TargetError):
            self.target.execute('C', 'e1', 'rebind', '/link', '/b')
        self.assertEqual(self.entry('/link')['destination'], '/a')
        moved = self.target.execute('C', 'e2', 'rebind', '/link', '/c')
        self.assertEqual(moved['after'], '/c')
        result = self.target.execute('A', 'e3', 'write', '/chain', 'A1')
        self.assertEqual(result['trace'], ['/chain', '/link', '/c'])
        self.assertEqual(self.value('/c'), 'A1')
        self.assertEqual(self.value('/a'), '1')

    def test_rename_breaking_follower_chain_rejected(self):
        self.start('A', 'write', {'/link': 'follow'})
        self.start('R', 'rename', {'/a': 'pin', '/b': 'pin'})
        with self.assertRaises(TargetError):
            self.target.execute('R', 'e1', 'rename', '/a', '/moved')
        self.assertEqual(self.value('/a'), '1')  # entry and mapping intact
        self.target.execute('A', 'e2', 'write', '/link', 'A1')
        self.assertEqual(self.value('/a'), 'A1')
        # renaming an entry nobody follows is allowed and moves the binding
        renamed = self.target.execute('R', 'e3', 'rename', '/b', '/moved')
        self.assertEqual(renamed['inode'], self.inode_of('/moved'))
        self.assertEqual(self.value('/moved'), '2')
        self.assertEqual(self.sessions.occupancy_of('R')['/moved'], ('entry', '/moved'))
        self.assertNotIn('/b', self.sessions.scope_of('R'))
        # the manager keeps its object under the new name and can move it back
        self.target.execute('R', 'e4', 'rename', '/moved', '/b')
        self.assertEqual(self.value('/b'), '2')

    def test_rename_allowed_against_pin_contract(self):
        self.start('A', 'write', {'/link': 'pin'})
        self.start('R', 'rename', {'/a': 'pin'})
        self.target.execute('R', 'e1', 'rename', '/a', '/moved')
        result = self.target.execute('A', 'e2', 'write', '/link', 'A1')
        self.assertEqual(result['inode'], self.inode_of('/moved'))
        self.assertEqual(self.value('/moved'), 'A1')

    def test_name_sessions_conflict_on_same_entry(self):
        self.start('C', 'rebind', {'/link': 'pin'})
        with self.assertRaises(SessionError):
            self.start('R', 'rename', {'/link': 'pin'})
        self.start('R2', 'rename', {'/chain': 'pin'})
        self.assertEqual(self.sessions.get('R2').status, 'active')

    def test_closed_session_releases_occupancy_but_effect_receipt_is_final(self):
        self.start('A', 'write', {'/link': 'follow'})
        receipt = self.target.execute('A', 'e1', 'write', '/link', 'A1')
        self.sessions.stop('A', 3, 'done')
        self.assertEqual(self.sessions.occupancy_of('A'), {})
        # the released inode can be taken by a later legitimate writer
        self.start('H', 'write', {'/a': 'follow'})
        # the original path is renamed away afterwards
        self.start('R', 'rename', {'/link': 'pin'})
        self.target.execute('R', 'e2', 'rename', '/link', '/gone')
        # the same effect retry only fetches the receipt: no redo, no redirect
        again = self.target.execute('A', 'e1', 'write', '/link', 'A1')
        self.assertEqual(again, receipt)
        self.assertEqual(self.value('/a'), 'A1')
        self.assertEqual(self.revision('/a'), 2)
        # new effects from the closed session stay rejected
        with self.assertRaises(TargetError):
            self.target.execute('A', 'e3', 'write', '/a', 'A2')
        # the successor's new effects are adjudicated under its own contract
        self.target.execute('H', 'e4', 'write', '/a', 'H1')
        self.assertEqual(self.revision('/a'), 3)

    def test_native_writers_and_scoped_writers_are_mutually_exclusive(self):
        self.start('N', 'write')
        with self.assertRaises(SessionError):
            self.start('A', 'write', {'/link': 'follow'})
        with self.assertRaises(SessionError):
            self.start('C', 'rebind', {'/link': 'pin'})
        self.sessions.stop('N', 3, 'done')
        self.start('A', 'write', {'/link': 'follow'})
        with self.assertRaises(SessionError):
            self.start('M', 'write')
        self.sessions.stop('A', 4, 'done')
        self.start('M', 'write')
        self.assertEqual(self.sessions.get('M').status, 'active')

    def test_scope_declaration_is_validated_and_cannot_expand_permission(self):
        with self.assertRaises(SessionError):
            self.start('R1', 'read', {'/link': 'follow'}, writable=False)
        with self.assertRaises(SessionError):
            self.start('R2', 'write', {})
        with self.assertRaises(SessionError):
            self.start('R3', 'write', {'/link': 'own'})
        with self.assertRaises(SessionError):
            self.start('R4', 'write', {'/missing': 'follow'})
        with self.assertRaises(SessionError):
            self.start('R5', 'rebind', {'/a': 'pin'})  # rebind manages links only
        with self.assertRaises(SessionError):
            self.start('R6', 'rebind', {'/link': 'follow'})  # entries are pinned
        with self.assertRaises(SessionError):
            self.start('R7', 'inspect', {'/link': 'follow'})
        self.start('A', 'write', {'/link': 'follow'})
        with self.assertRaises(TargetError):
            self.target.execute('A', 'e1', 'write', '/b', 'X')  # outside declared scope
        with self.assertRaises(TargetError):
            self.target.execute('A', 'e2', 'rebind', '/link', '/c')  # command not consumed
        self.assertEqual(self.value('/b'), '2')
        self.assertEqual(self.entry('/link')['destination'], '/a')

    def test_restart_epoch_fence_releases_scoped_occupancy(self):
        self.start('A', 'write', {'/link': 'follow'})
        restarted = dict(self.pod, restart_epoch=2)
        with self.assertRaises(SessionError):
            self.sessions.resume('A', restarted, 3)
        self.assertEqual(self.sessions.get('A').status, 'closed')
        self.assertEqual(self.sessions.occupancy_of('A'), {})
        with self.assertRaises(TargetError):
            self.target.execute('A', 'e1', 'write', '/link', 'X')
        self.start('H', 'write', {'/a': 'follow'})
        self.assertEqual(self.sessions.get('H').status, 'active')


if __name__ == '__main__':
    unittest.main()
