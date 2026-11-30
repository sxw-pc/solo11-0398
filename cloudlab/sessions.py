"""Session lifecycle and exclusive writer arbitration for debug containers."""

import sqlite3
from dataclasses import dataclass
from .authorization import GrantBook, AuthorizationError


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
    def __init__(self, connection: sqlite3.Connection, grants: GrantBook):
        self.db = connection
        self.grants = grants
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
        if request['writable']:
            active = self.db.execute('''SELECT session_id FROM debug_sessions
                WHERE pod_uid=? AND container=? AND writable=1 AND status='active' ''',
                (pod['uid'], request['container'])).fetchone()
            if active:
                raise SessionError(f'writer held by {active["session_id"]}')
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
        return self.get(sid)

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
        return self.get(session_id)

    def close_revoked(self, grant_id: str, grant_version: int, now: int) -> list[str]:
        rows = self.db.execute('''SELECT session_id FROM debug_sessions
            WHERE grant_id=? AND grant_version=? AND status='active' ''',
            (grant_id, grant_version)).fetchall()
        ids = [row['session_id'] for row in rows]
        for sid in ids:
            self.stop(sid, now, 'grant revoked')
        return ids

    def close_revoked_pairs(self, scopes: list[dict], now: int) -> list[str]:
        """Close active sessions whose pinned grant/command/container matches a
        revoked in-group pair scope, leaving every other combination usable."""
        ids = []
        for scope in scopes:
            rows = self.db.execute('''SELECT session_id FROM debug_sessions
                WHERE grant_id=? AND command=? AND container=? AND status='active' ''',
                (scope['grant_id'], scope['command'], scope['container'])).fetchall()
            for row in rows:
                if row['session_id'] not in ids:
                    ids.append(row['session_id'])
        for sid in ids:
            self.stop(sid, now, 'grant pair revoked')
        return ids
