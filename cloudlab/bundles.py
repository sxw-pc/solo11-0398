"""Literal singleton alternatives for one debug session, without a scope optimizer."""
import json
from .authorization import GrantBook, AuthorizationError


class BundleBook(GrantBook):
    def __init__(self, db):
        super().__init__(db)
        db.executescript('''
        CREATE TABLE IF NOT EXISTS debug_bundles(
            bundle TEXT PRIMARY KEY, request TEXT NOT NULL, spent_by TEXT);
        CREATE TABLE IF NOT EXISTS bundle_slots(
            bundle TEXT NOT NULL, grant_id TEXT PRIMARY KEY,
            command TEXT NOT NULL, container TEXT NOT NULL,
            UNIQUE(bundle,command,container));
        ''')

    def issue_bundle(self, bundle, namespace, uid, pairs, starts, expires, policy, now):
        pairs = sorted({tuple(pair) for pair in pairs})
        if not pairs or any(len(pair) != 2 for pair in pairs):
            raise AuthorizationError('nonempty literal command/container pairs required')
        request = json.dumps([namespace, uid, pairs, starts, expires], ensure_ascii=False)
        old = self.db.execute('SELECT * FROM debug_bundles WHERE bundle=?', (bundle,)).fetchone()
        if old:
            if old['request'] != request:
                raise AuthorizationError('bundle identity changed')
            return self.inspect_bundle(bundle)
        # Validate every alternative before issuing any credential.
        if namespace not in policy['namespaces'] or uid != policy['pod_uid']:
            raise AuthorizationError('bundle target not approved')
        if not starts <= now < expires or expires - starts > policy['max_duration']:
            raise AuthorizationError('bundle window not approved')
        if any(command not in policy['commands'] or container not in policy['containers']
               for command, container in pairs):
            raise AuthorizationError('bundle alternative outside policy')
        with self.db:
            self.db.execute('INSERT INTO debug_bundles VALUES (?,?,NULL)', (bundle, request))
        for i, (command, container) in enumerate(pairs):
            gid = f'{bundle}:literal:{i}'
            self.issue(dict(grant_id=gid, version=1, namespace=namespace, pod_uid=uid,
                            commands=[command], containers=[container], starts_at=starts,
                            expires_at=expires), policy, now)
            with self.db:
                self.db.execute('INSERT INTO bundle_slots VALUES (?,?,?,?)',
                                (bundle, gid, command, container))
        return self.inspect_bundle(bundle)

    def inspect_bundle(self, bundle):
        header = self.db.execute('SELECT * FROM debug_bundles WHERE bundle=?', (bundle,)).fetchone()
        if header is None:
            raise AuthorizationError('bundle not found')
        return dict(bundle=bundle, spent_by=header['spent_by'], alternatives=[dict(r) for r in
                    self.db.execute('SELECT * FROM bundle_slots WHERE bundle=? ORDER BY grant_id', (bundle,))])

    def consume(self, grant_id, version, session_id, now, command, container, pod_uid):
        slot = self.db.execute('SELECT * FROM bundle_slots WHERE grant_id=?', (grant_id,)).fetchone()
        if slot is None:
            return super().consume(grant_id, version, session_id, now, command, container, pod_uid)
        # All supported slots are singletons. No rectangle coalescing is provided.
        if (slot['command'], slot['container']) != (command, container):
            raise AuthorizationError('command/container differs from literal alternative')
        header = self.inspect_bundle(slot['bundle'])
        if header['spent_by'] not in (None, session_id):
            raise AuthorizationError('one bundle permits only one actual session')
        grant = super().consume(grant_id, version, session_id, now, command, container, pod_uid)
        with self.db:
            updated = self.db.execute('UPDATE debug_bundles SET spent_by=? WHERE bundle=? '
                                      'AND (spent_by IS NULL OR spent_by=?)',
                                      (session_id, slot['bundle'], session_id))
            if updated.rowcount != 1:
                raise AuthorizationError('another session consumed the bundle')
        return grant

    def revoke_pair(self, bundle, command, container, now, reason):
        slot = self.db.execute('SELECT * FROM bundle_slots WHERE bundle=? AND command=? AND container=?',
                               (bundle, command, container)).fetchone()
        if slot is None:
            raise AuthorizationError('pair not in literal bundle')
        return self.revoke(slot['grant_id'], 1, now, reason)
