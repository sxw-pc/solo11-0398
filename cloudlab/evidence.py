"""Ordered debug output fragments, sealing, and post-revocation attribution."""

import hashlib
import sqlite3
from dataclasses import dataclass
from .sessions import SessionBook, SessionError


class EvidenceError(ValueError):
    pass


@dataclass(frozen=True)
class SealDecision:
    session_id: str
    status: str
    segment_count: int
    missing: tuple[int, ...]
    content_digest: str | None
    reason: str


class EvidenceBook:
    def __init__(self, connection: sqlite3.Connection, sessions: SessionBook):
        self.db = connection
        self.sessions = sessions
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS output_segments (
            session_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
            at_time INTEGER NOT NULL, payload TEXT NOT NULL,
            payload_digest TEXT NOT NULL, PRIMARY KEY(session_id,ordinal));
        CREATE TABLE IF NOT EXISTS evidence_seals (
            session_id TEXT NOT NULL, seal_version INTEGER NOT NULL,
            status TEXT NOT NULL, expected_segments INTEGER NOT NULL,
            missing TEXT NOT NULL, content_digest TEXT,
            reason TEXT NOT NULL, PRIMARY KEY(session_id,seal_version));
        CREATE TABLE IF NOT EXISTS audit_violations (
            session_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
            grant_id TEXT NOT NULL, revoked_at INTEGER NOT NULL,
            observed_at INTEGER NOT NULL, reason TEXT NOT NULL,
            PRIMARY KEY(session_id,ordinal));
        """)

    def _pair_revocations_available(self) -> bool:
        return self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='bundle_pair_revocations'").fetchone() is not None

    def append(self, session_id: str, ordinal: int, at_time: int, payload: str) -> str:
        session = self.sessions.get(session_id)
        if ordinal < 1:
            raise EvidenceError('segment ordinal must start at one')
        if at_time < session.started_at:
            raise EvidenceError('segment predates session')
        content_hash = hashlib.sha256(payload.encode('utf-8')).hexdigest()
        existing = self.db.execute('SELECT payload_digest FROM output_segments WHERE session_id=? AND ordinal=?',
                                   (session_id, ordinal)).fetchone()
        if existing:
            if existing['payload_digest'] != content_hash:
                raise EvidenceError('segment ordinal reused with different payload')
            return content_hash
        with self.db:
            self.db.execute('INSERT INTO output_segments VALUES (?,?,?,?,?)',
                            (session_id, ordinal, at_time, payload, content_hash))
            revoke = self.db.execute('''SELECT r.grant_id,r.revoked_at FROM grant_revocations r
                JOIN debug_sessions s ON s.grant_id=r.grant_id AND s.grant_version=r.version
                WHERE s.session_id=? AND r.revoked_at<=?
                ORDER BY r.revoked_at,r.grant_id LIMIT 1''', (session_id, at_time)).fetchone()
            reason = 'execution evidence arrived after grant revocation'
            if revoke is None and self._pair_revocations_available():
                # Merged-range credentials are revoked per actual combination:
                # judge this fragment by the session's pinned command/container
                # and the in-group pair revocations, not by credential identity.
                revoke = self.db.execute('''SELECT s.grant_id AS grant_id,p.revoked_at AS revoked_at
                    FROM bundle_pair_revocations p
                    JOIN debug_sessions s ON s.command=p.command AND s.container=p.container
                    JOIN bundle_grants g ON g.bundle=p.bundle AND g.grant_id=s.grant_id
                    WHERE s.session_id=? AND p.revoked_at<=?
                    ORDER BY p.revoked_at LIMIT 1''', (session_id, at_time)).fetchone()
                if revoke:
                    reason = 'execution evidence arrived after grant pair revocation'
            if revoke:
                self.db.execute('INSERT INTO audit_violations VALUES (?,?,?,?,?,?)',
                                (session_id, ordinal, revoke['grant_id'], revoke['revoked_at'],
                                 at_time, reason))
        return content_hash

    def seal(self, session_id: str, expected_segments: int) -> SealDecision:
        if expected_segments < 0:
            raise EvidenceError('negative segment count')
        self.sessions.get(session_id)
        rows = self.db.execute('SELECT * FROM output_segments WHERE session_id=? ORDER BY ordinal',
                               (session_id,)).fetchall()
        actual = {row['ordinal'] for row in rows}
        missing = tuple(sorted(set(range(1, expected_segments + 1)) - actual))
        extra = sorted(actual - set(range(1, expected_segments + 1)))
        violations = self.db.execute('SELECT COUNT(*) FROM audit_violations WHERE session_id=?',
                                     (session_id,)).fetchone()[0]
        if extra:
            status, reason = 'incomplete', 'unexpected segment beyond expected count'
        elif missing:
            status, reason = 'incomplete', f'missing segment ordinals {missing}'
        elif violations:
            status, reason = 'violating', 'post-revocation execution evidence exists'
        else:
            status, reason = 'sealed', 'complete ordered evidence stream'
        digest = hashlib.sha256(''.join(row['payload_digest'] for row in rows).encode()).hexdigest() if not missing and not extra else None
        latest = self.db.execute('SELECT MAX(seal_version) AS v FROM evidence_seals WHERE session_id=?',
                                 (session_id,)).fetchone()['v'] or 0
        with self.db:
            self.db.execute('INSERT INTO evidence_seals VALUES (?,?,?,?,?,?,?)',
                            (session_id, latest + 1, status, expected_segments, str(missing), digest, reason))
        return SealDecision(session_id, status, len(rows), missing, digest, reason)

    def verify(self, session_id: str) -> SealDecision:
        last = self.db.execute('SELECT * FROM evidence_seals WHERE session_id=? ORDER BY seal_version DESC LIMIT 1',
                               (session_id,)).fetchone()
        if not last:
            raise EvidenceError('session has no seal')
        current = self.seal(session_id, last['expected_segments'])
        if current.status != last['status'] or current.content_digest != last['content_digest']:
            raise EvidenceError('sealed evidence changed; prior conclusion is stale')
        return current
