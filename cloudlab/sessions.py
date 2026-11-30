"""Session lifecycle and exclusive writer arbitration for debug containers."""

import sqlite3
from dataclasses import dataclass
from .authorization import GrantBook, AuthorizationError
from .target import TargetError


class SessionError(ValueError):
    pass


@dataclass(frozen=True)
class SessionDecision:
    session_id: str
    status: str
    pod_uid: str
    restart_epoch: int
    started_at: int
    ended_at: int | None
    reason: str


class SessionBook:
    """Debug sessions plus optional object-level write occupancy.

    A writable session without a ``scope`` declaration keeps the historical
    container-wide exclusivity. ``scope={path: contract}`` is an explicit
    self-narrowing of the consumed command and container permission, never an
    expansion: data commands (read/write) occupy the inode each declared path
    currently resolves to ('follow' stays bound to the logical name across
    safe rebinds, 'pin' stays bound to that physical inode), while name
    commands (rebind/rename) pin the declared entry itself. Scoped sessions
    whose held objects are disjoint are admitted concurrently.
    """

    DATA_COMMANDS = ('read', 'write')
    NAME_COMMANDS = ('rebind', 'rename')
    CONTRACTS = ('follow', 'pin')

    def __init__(self, connection: sqlite3.Connection, grants: GrantBook):
        self.db = connection
        self.grants = grants
        self.targets = None  # TargetBook binds itself here for scoped admission
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS pod_snapshots (
            session_id TEXT PRIMARY KEY, pod_uid TEXT NOT NULL,
            restart_epoch INTEGER NOT NULL, container TEXT NOT NULL,
            observed_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS debug_sessions (
            session_id TEXT PRIMARY KEY, grant_id TEXT NOT NULL,
            grant_version INTEGER NOT NULL, pod_uid TEXT NOT NULL,
            container TEXT NOT NULL, command TEXT NOT NULL,
            restart_epoch INTEGER NOT NULL, writable INTEGER NOT NULL,
            status TEXT NOT NULL, started_at INTEGER NOT NULL,
            ended_at INTEGER, reason TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_debug_session_pod
            ON debug_sessions(pod_uid,container,status);
        CREATE TABLE IF NOT EXISTS session_transitions (
            session_id TEXT NOT NULL, sequence INTEGER NOT NULL,
            from_status TEXT, to_status TEXT NOT NULL,
            at_time INTEGER NOT NULL, reason TEXT NOT NULL,
            PRIMARY KEY(session_id,sequence));
        CREATE TABLE IF NOT EXISTS session_scope (
            session_id TEXT NOT NULL, path TEXT NOT NULL,
            contract TEXT NOT NULL,
            PRIMARY KEY(session_id,path));
        CREATE TABLE IF NOT EXISTS session_occupancy (
            session_id TEXT NOT NULL, path TEXT NOT NULL,
            uid TEXT NOT NULL, container TEXT NOT NULL,
            kind TEXT NOT NULL, object TEXT NOT NULL,
            PRIMARY KEY(session_id,path));
        """)

    def get(self, session_id: str) -> SessionDecision:
        row = self.db.execute('SELECT * FROM debug_sessions WHERE session_id=?',
                              (session_id,)).fetchone()
        if not row:
            raise SessionError('session not found')
        return SessionDecision(row['session_id'], row['status'], row['pod_uid'],
                               row['restart_epoch'], row['started_at'], row['ended_at'], row['reason'])

    def start(self, request: dict, pod: dict, now: int) -> SessionDecision:
        sid = request['session_id']
        old = self.db.execute('SELECT * FROM debug_sessions WHERE session_id=?', (sid,)).fetchone()
        if old:
            if old['pod_uid'] != pod['uid'] or old['restart_epoch'] != pod['restart_epoch']:
                raise SessionError('session ID reused for another Pod epoch')
            return self.get(sid)
        if pod['phase'] != 'Running':
            raise SessionError('Pod is not running')
        if request['container'] not in pod['containers']:
            raise SessionError('container absent in Pod snapshot')
        scope = request.get('scope')
        plan = []
        if scope is None:
            if request['writable']:
                active = self.db.execute('''SELECT session_id FROM debug_sessions
                    WHERE pod_uid=? AND container=? AND writable=1 AND status='active' ''',
                    (pod['uid'], request['container'])).fetchone()
                if active:
                    raise SessionError(f'writer held by {active["session_id"]}')
        else:
            plan = self._plan_scope(request, pod, scope)
        try:
            self.grants.consume(request['grant_id'], request['grant_version'], sid, now,
                                request['command'], request['container'], pod['uid'])
        except AuthorizationError as exc:
            raise SessionError(str(exc)) from exc
        with self.db:
            self.db.execute('INSERT INTO pod_snapshots VALUES (?,?,?,?,?)',
                            (sid, pod['uid'], pod['restart_epoch'], request['container'], now))
            self.db.execute('INSERT INTO debug_sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                            (sid, request['grant_id'], request['grant_version'], pod['uid'],
                             request['container'], request['command'], pod['restart_epoch'],
                             int(request['writable']), 'active', now, None, 'grant consumed'))
            self.db.execute('INSERT INTO session_transitions VALUES (?,?,?,?,?,?)',
                            (sid, 1, None, 'active', now, 'grant consumed'))
            for path, contract in (scope or {}).items():
                self.db.execute('INSERT INTO session_scope VALUES (?,?,?)', (sid, path, contract))
            for path, kind, held in plan:
                self.db.execute('INSERT INTO session_occupancy VALUES (?,?,?,?,?,?)',
                                (sid, path, pod['uid'], request['container'], kind, held))
        return self.get(sid)

    def _plan_scope(self, request: dict, pod: dict, scope: dict) -> list:
        """Validate a scope declaration and resolve its current occupancy.

        Returns (path, kind, object) rows to insert. Data sessions hold the
        inode each declared name resolves to right now; name sessions hold the
        declared entry itself. Admission fails if a native writer is active or
        any resolved object is already held in this container.
        """
        if not request['writable']:
            raise SessionError('scoped contract requires a writable session')
        if not isinstance(scope, dict) or not scope:
            raise SessionError('scoped contract must declare at least one path')
        if self.targets is None:
            raise SessionError('scoped contract requires a bound target book')
        command = request['command']
        if command in self.DATA_COMMANDS:
            kind = 'inode'
        elif command in self.NAME_COMMANDS:
            kind = 'entry'
        else:
            raise SessionError(f'scoped contract unsupported for command {command!r}')
        uid, container = pod['uid'], request['container']
        plan = []
        for path, contract in scope.items():
            if contract not in self.CONTRACTS:
                raise SessionError(f'unknown scope contract {contract!r}')
            try:
                if kind == 'inode':
                    inode, _ = self.targets.resolve(uid, container, path)
                    plan.append((path, 'inode', inode))
                    continue
                entry = self.targets.entry(uid, container, path)
            except TargetError as exc:
                raise SessionError(f'declared path {path!r} invalid: {exc}') from exc
            if contract != 'pin':
                raise SessionError('name entries are pinned to their managing session')
            if entry is None:
                raise SessionError(f'declared name {path!r} absent on target')
            if command == 'rebind' and entry['kind'] != 'link':
                raise SessionError('rebind scope requires symbolic links')
            plan.append((path, 'entry', path))
        native = self.db.execute('''SELECT session_id FROM debug_sessions s
            WHERE s.pod_uid=? AND s.container=? AND s.writable=1 AND s.status='active'
            AND NOT EXISTS(SELECT 1 FROM session_scope sc WHERE sc.session_id=s.session_id)''',
            (uid, container)).fetchone()
        if native:
            raise SessionError(f'writer held by {native["session_id"]}')
        for path, kind, held in plan:
            clash = self.db.execute('''SELECT session_id FROM session_occupancy
                WHERE uid=? AND container=? AND kind=? AND object=?''',
                (uid, container, kind, held)).fetchone()
            if clash:
                raise SessionError(f'{kind} already held by {clash["session_id"]}')
        return plan

    def scope_of(self, session_id: str) -> dict:
        rows = self.db.execute('SELECT path, contract FROM session_scope WHERE session_id=?',
                               (session_id,)).fetchall()
        return {row['path']: row['contract'] for row in rows}

    def occupancy_of(self, session_id: str) -> dict:
        rows = self.db.execute('SELECT path, kind, object FROM session_occupancy WHERE session_id=?',
                               (session_id,)).fetchall()
        return {row['path']: (row['kind'], row['object']) for row in rows}

    def active_followers(self, uid: str, container: str):
        """Active sessions whose follow contract binds a logical name here."""
        return self.db.execute('''SELECT sc.session_id AS session_id, sc.path AS path
            FROM session_scope sc JOIN debug_sessions s ON s.session_id=sc.session_id
            WHERE s.pod_uid=? AND s.container=? AND s.status='active' AND sc.contract='follow' ''',
            (uid, container)).fetchall()

    def occupancy_holder(self, uid: str, container: str, kind: str, held: str, exclude=None):
        rows = self.db.execute('''SELECT session_id FROM session_occupancy
            WHERE uid=? AND container=? AND kind=? AND object=?''',
            (uid, container, kind, held)).fetchall()
        return next((row['session_id'] for row in rows if row['session_id'] != exclude), None)

    def transfer_occupancy(self, session_id: str, path: str, held: str):
        self.db.execute('UPDATE session_occupancy SET object=? WHERE session_id=? AND path=?',
                        (held, session_id, path))

    def move_scoped_entry(self, session_id: str, old_path: str, new_path: str):
        """Keep a name session bound to its entry after the entry is renamed."""
        self.db.execute('UPDATE session_scope SET path=? WHERE session_id=? AND path=?',
                        (new_path, session_id, old_path))
        self.db.execute('''UPDATE session_occupancy SET path=?, object=?
            WHERE session_id=? AND path=? AND kind='entry' ''',
                        (new_path, new_path, session_id, old_path))

    def resume(self, session_id: str, pod: dict, now: int) -> SessionDecision:
        session = self.get(session_id)
        if session.status != 'active':
            raise SessionError('closed session cannot resume')
        if pod['uid'] != session.pod_uid:
            self.stop(session_id, now, 'Pod UID changed; old session fenced')
            raise SessionError('Pod UID changed; old session fenced')
        if pod['restart_epoch'] != session.restart_epoch:
            self.stop(session_id, now, 'container restart epoch changed')
            raise SessionError('restart invalidates session continuation')
        if pod['phase'] != 'Running':
            self.stop(session_id, now, 'Pod left Running phase')
            raise SessionError('Pod no longer running')
        return session

    def stop(self, session_id: str, now: int, reason: str) -> SessionDecision:
        session = self.get(session_id)
        if session.status != 'active':
            if session.reason != reason:
                raise SessionError('session already closed for another reason')
            return session
        if now < session.started_at:
            raise SessionError('stop precedes start')
        seq = self.db.execute('SELECT MAX(sequence) AS v FROM session_transitions WHERE session_id=?',
                              (session_id,)).fetchone()['v'] or 0
        with self.db:
            self.db.execute('UPDATE debug_sessions SET status=?,ended_at=?,reason=? WHERE session_id=?',
                            ('closed', now, reason, session_id))
            self.db.execute('INSERT INTO session_transitions VALUES (?,?,?,?,?,?)',
                            (session_id, seq + 1, 'active', 'closed', now, reason))
            self.db.execute('DELETE FROM session_occupancy WHERE session_id=?', (session_id,))
        return self.get(session_id)

    def close_revoked(self, grant_id: str, grant_version: int, now: int) -> list[str]:
        rows = self.db.execute('''SELECT session_id FROM debug_sessions
            WHERE grant_id=? AND grant_version=? AND status='active' ''',
            (grant_id, grant_version)).fetchall()
        ids = [row['session_id'] for row in rows]
        for sid in ids:
            self.stop(sid, now, 'grant revoked')
        return ids
