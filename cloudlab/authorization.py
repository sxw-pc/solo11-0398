"""Short lived, Pod UID bound grants for an offline debug control plane."""

import json
import sqlite3
from dataclasses import dataclass


class AuthorizationError(ValueError):
    pass


@dataclass(frozen=True)
class GrantDecision:
    grant_id: str
    version: int
    status: str
    reason: str
    pod_uid: str
    namespace: str
    expires_at: int


class ReadPermitError(AuthorizationError):
    pass


@dataclass(frozen=True)
class ReadPermitDecision:
    """A read permit is deliberately separate from an execution grant."""

    permit_id: str
    recipient: str
    session_id: str
    seal_version: int
    audience: str
    ordinals: tuple[int, ...]
    status: str
    reason: str
    issued_at: int


class GrantBook:
    def __init__(self, connection: sqlite3.Connection):
        self.db = connection
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS grant_requests (
            grant_id TEXT NOT NULL, version INTEGER NOT NULL,
            namespace TEXT NOT NULL, pod_uid TEXT NOT NULL,
            requested_commands TEXT NOT NULL, requested_containers TEXT NOT NULL,
            starts_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
            PRIMARY KEY(grant_id,version));
        CREATE TABLE IF NOT EXISTS grant_credentials (
            grant_id TEXT NOT NULL, version INTEGER NOT NULL,
            status TEXT NOT NULL, reason TEXT NOT NULL,
            approved_commands TEXT NOT NULL, approved_containers TEXT NOT NULL,
            consumed_by TEXT,
            PRIMARY KEY(grant_id,version),
            FOREIGN KEY(grant_id,version) REFERENCES grant_requests(grant_id,version));
        CREATE TABLE IF NOT EXISTS grant_revocations (
            grant_id TEXT NOT NULL, version INTEGER NOT NULL,
            revoked_at INTEGER NOT NULL, reason TEXT NOT NULL,
            PRIMARY KEY(grant_id,version));
        CREATE TABLE IF NOT EXISTS read_permits (
            permit_id TEXT PRIMARY KEY,
            recipient TEXT NOT NULL, session_id TEXT NOT NULL,
            seal_version INTEGER NOT NULL, audience TEXT NOT NULL,
            ordinals TEXT NOT NULL, issued_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS read_permit_revocations (
            permit_id TEXT NOT NULL, revoked_at INTEGER NOT NULL,
            reason TEXT NOT NULL, PRIMARY KEY(permit_id));
        """)

    def issue(self, request: dict, policy: dict, now: int) -> GrantDecision:
        gid = request['grant_id']
        version = request['version']
        if not isinstance(version, int) or version < 1:
            raise AuthorizationError('grant version must be positive')
        existing = self.db.execute(
            'SELECT * FROM grant_requests WHERE grant_id=? AND version=?',
            (gid, version)).fetchone()
        if existing:
            previous = (existing['namespace'], existing['pod_uid'],
                        json.loads(existing['requested_commands']),
                        json.loads(existing['requested_containers']),
                        existing['starts_at'], existing['expires_at'])
            current = (request['namespace'], request['pod_uid'],
                       sorted(set(request['commands'])), sorted(set(request['containers'])),
                       request['starts_at'], request['expires_at'])
            if previous != current:
                raise AuthorizationError('grant request changed at same version')
            return self.get(gid, version)
        newest = self.db.execute(
            'SELECT MAX(version) AS v FROM grant_requests WHERE grant_id=?', (gid,)).fetchone()['v'] or 0
        if version < newest:
            raise AuthorizationError('stale grant version cannot replace current')
        commands = sorted(set(request['commands']))
        containers = sorted(set(request['containers']))
        allowed_commands = set(policy['commands'])
        allowed_containers = set(policy['containers'])
        start = request['starts_at']
        end = request['expires_at']
        checks = [
            (request['namespace'] in policy['namespaces'], 'namespace outside authorization policy'),
            (request['pod_uid'] == policy['pod_uid'], 'Pod UID differs from approved instance'),
            (bool(commands) and set(commands) <= allowed_commands, 'command exceeds permitted capability'),
            (bool(containers) and set(containers) <= allowed_containers, 'target container not approved'),
            (start <= now < end, 'grant validity window does not include issuance'),
            (end - start <= policy['max_duration'], 'grant duration exceeds policy'),
        ]
        failure = next((reason for valid, reason in checks if not valid), None)
        status = 'denied' if failure else 'active'
        reason = failure or 'request matches Pod, scope, and validity policy'
        with self.db:
            self.db.execute(
                'INSERT INTO grant_requests VALUES (?,?,?,?,?,?,?,?)',
                (gid, version, request['namespace'], request['pod_uid'],
                 json.dumps(commands), json.dumps(containers), start, end))
            self.db.execute(
                'INSERT INTO grant_credentials VALUES (?,?,?,?,?,?,NULL)',
                (gid, version, status, reason, json.dumps(commands), json.dumps(containers)))
        return self.get(gid, version)

    def get(self, grant_id: str, version: int | None = None) -> GrantDecision:
        where = 'AND r.version=?' if version is not None else 'ORDER BY r.version DESC LIMIT 1'
        args = (grant_id, version) if version is not None else (grant_id,)
        row = self.db.execute(f'''SELECT r.*,c.status,c.reason FROM grant_requests r
            JOIN grant_credentials c USING(grant_id,version)
            WHERE r.grant_id=? {where}''', args).fetchone()
        if not row:
            raise AuthorizationError('grant not found')
        return GrantDecision(row['grant_id'], row['version'], row['status'], row['reason'],
                             row['pod_uid'], row['namespace'], row['expires_at'])

    def consume(self, grant_id: str, version: int, session_id: str, now: int,
                command: str, container: str, pod_uid: str) -> GrantDecision:
        grant = self.get(grant_id, version)
        row = self.db.execute(
            'SELECT * FROM grant_credentials WHERE grant_id=? AND version=?',
            (grant_id, version)).fetchone()
        if grant.status != 'active':
            raise AuthorizationError('grant is no longer active')
        if now >= grant.expires_at:
            raise AuthorizationError('grant expired before session start')
        if pod_uid != grant.pod_uid:
            raise AuthorizationError('Pod was replaced after grant issuance')
        if command not in json.loads(row['approved_commands']):
            raise AuthorizationError('command outside grant scope')
        if container not in json.loads(row['approved_containers']):
            raise AuthorizationError('container outside grant scope')
        if row['consumed_by'] and row['consumed_by'] != session_id:
            raise AuthorizationError('one-time grant already consumed')
        with self.db:
            self.db.execute('UPDATE grant_credentials SET consumed_by=? WHERE grant_id=? AND version=?',
                            (session_id, grant_id, version))
        return self.get(grant_id, version)

    def revoke(self, grant_id: str, version: int, now: int, reason: str) -> GrantDecision:
        previous = self.get(grant_id, version)
        if previous.status == 'denied':
            raise AuthorizationError('denied grant cannot be revoked')
        old = self.db.execute('SELECT * FROM grant_revocations WHERE grant_id=? AND version=?',
                              (grant_id, version)).fetchone()
        if old:
            if old['revoked_at'] != now or old['reason'] != reason:
                raise AuthorizationError('conflicting revocation evidence')
            return self.get(grant_id, version)
        with self.db:
            self.db.execute('INSERT INTO grant_revocations VALUES (?,?,?,?)',
                            (grant_id, version, now, reason))
            self.db.execute('UPDATE grant_credentials SET status=?,reason=? WHERE grant_id=? AND version=?',
                            ('revoked', reason, grant_id, version))
        return self.get(grant_id, version)

    # ------------------------------------------------------------------
    # Selective read permits.  These never consume or extend an execution
    # grant: a permit is bound to one recipient, one session, one seal version
    # and one exact set of ordinals.
    # ------------------------------------------------------------------

    def issue_read_permit(self, permit: dict, now: int) -> ReadPermitDecision:
        pid = permit['permit_id']
        recipient = permit['recipient']
        session_id = permit['session_id']
        seal_version = permit['seal_version']
        audience = permit.get('audience', 'internal')
        ordinals = tuple(sorted(set(permit['ordinals'])))
        if not pid or not recipient or not session_id:
            raise ReadPermitError('permit must name id, recipient, and session')
        if not isinstance(seal_version, int) or seal_version < 1:
            raise ReadPermitError('permit must bind a sealed version')
        if not ordinals or ordinals[0] < 1 or any(not isinstance(x, int) for x in ordinals):
            raise ReadPermitError('permit ordinals must be positive integers')
        if audience not in ('internal', 'external'):
            raise ReadPermitError('unknown audit audience')
        old = self.db.execute('SELECT * FROM read_permits WHERE permit_id=?', (pid,)).fetchone()
        if old:
            previous = (old['recipient'], old['session_id'], old['seal_version'],
                        old['audience'], tuple(json.loads(old['ordinals'])))
            if previous != (recipient, session_id, seal_version, audience, ordinals):
                raise ReadPermitError('permit id already bound to different scope')
            return self.read_permit(pid, now)
        with self.db:
            self.db.execute('INSERT INTO read_permits VALUES (?,?,?,?,?,?,?)',
                            (pid, recipient, session_id, seal_version, audience,
                             json.dumps(list(ordinals)), now))
        return self.read_permit(pid, now)

    def read_permit(self, permit_id: str, now: int | None = None) -> ReadPermitDecision:
        row = self.db.execute('SELECT * FROM read_permits WHERE permit_id=?',
                              (permit_id,)).fetchone()
        if not row:
            raise ReadPermitError('read permit not found')
        revoked = self.db.execute('SELECT * FROM read_permit_revocations WHERE permit_id=?',
                                  (permit_id,)).fetchone()
        if revoked:
            status, reason = 'revoked', revoked['reason']
        else:
            status, reason = 'active', 'permit matches recipient, session, and seal version'
        return ReadPermitDecision(row['permit_id'], row['recipient'], row['session_id'],
                                  row['seal_version'], row['audience'],
                                  tuple(json.loads(row['ordinals'])), status, reason,
                                  row['issued_at'])

    def revoke_read_permit(self, permit_id: str, now: int, reason: str) -> ReadPermitDecision:
        permit = self.read_permit(permit_id, now)
        old = self.db.execute('SELECT * FROM read_permit_revocations WHERE permit_id=?',
                              (permit_id,)).fetchone()
        if old:
            if old['revoked_at'] != now or old['reason'] != reason:
                raise ReadPermitError('conflicting revocation evidence')
            return self.read_permit(permit_id, now)
        with self.db:
            self.db.execute('INSERT INTO read_permit_revocations VALUES (?,?,?)',
                            (permit_id, now, reason))
        return self.read_permit(permit_id, now)

    def require_read(self, permit_id: str, recipient: str, session_id: str,
                     seal_version: int, ordinals, now: int) -> ReadPermitDecision:
        permit = self.read_permit(permit_id, now)
        if permit.status != 'active':
            raise ReadPermitError('read permit is no longer active')
        if permit.recipient != recipient:
            raise ReadPermitError('read permit belongs to another recipient')
        if permit.session_id != session_id or permit.seal_version != seal_version:
            raise ReadPermitError('read permit does not cover this session or sealed version')
        requested = tuple(sorted(set(ordinals)))
        if not requested:
            raise ReadPermitError('no ordinals requested')
        if not set(requested) <= set(permit.ordinals):
            raise ReadPermitError('requested ordinals exceed permit scope')
        return permit
