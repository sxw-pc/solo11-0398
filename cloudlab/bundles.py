"""One-session debug bundles: literal singletons or compact rectangle covers.

A bundle groups candidate command/container combinations under a single
consumption identity: the whole group can start only one actual session, no
matter how many credentials were issued for it.  ``issue_bundle`` keeps the
original literal one-pair-per-credential interface.  ``issue_compact_bundle``
lets the applicant pick one non-dominated rectangle cover of the contract
(required pairs M plus explicitly allowed extra pairs E) so fewer credentials
are actually signed and distributed — never a hidden superset, and never a
shadow set of uncounted credentials on the side.
"""
import json
from .authorization import GrantBook, AuthorizationError
from .rectangles import plan_frontier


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
        CREATE TABLE IF NOT EXISTS bundle_grants(
            bundle TEXT NOT NULL, grant_id TEXT PRIMARY KEY,
            commands TEXT NOT NULL, containers TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS bundle_pair_revocations(
            bundle TEXT NOT NULL, command TEXT NOT NULL, container TEXT NOT NULL,
            revoked_at INTEGER NOT NULL, reason TEXT NOT NULL,
            PRIMARY KEY(bundle,command,container));
        CREATE TABLE IF NOT EXISTS bundle_consumption(
            bundle TEXT PRIMARY KEY, session_id TEXT NOT NULL, grant_id TEXT NOT NULL,
            command TEXT NOT NULL, container TEXT NOT NULL);
        ''')

    @staticmethod
    def _contract(required, extra):
        required = sorted({tuple(pair) for pair in required})
        extra = sorted({tuple(pair) for pair in extra})
        if not required or any(len(pair) != 2 for pair in required + extra):
            raise AuthorizationError('nonempty literal command/container pairs required')
        return required, extra

    @staticmethod
    def _check_target(namespace, uid, pairs, starts, expires, policy, now):
        if namespace not in policy['namespaces'] or uid != policy['pod_uid']:
            raise AuthorizationError('bundle target not approved')
        if not starts <= now < expires or expires - starts > policy['max_duration']:
            raise AuthorizationError('bundle window not approved')
        if any(command not in policy['commands'] or container not in policy['containers']
               for command, container in pairs):
            raise AuthorizationError('bundle alternative outside policy')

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
        self._check_target(namespace, uid, pairs, starts, expires, policy, now)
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

    def plan_compact_bundle(self, namespace, uid, required, extra, starts, expires,
                            policy, now):
        """Compute the non-dominated rectangle covers of a bundle contract.

        Planning is read-only: it validates the contract against the policy
        but issues nothing and consumes no permission.  Every returned plan
        carries its actual credential ranges, so the applicant explicitly
        chooses which extra combinations (if any) the merged credentials open.
        """
        required, extra = self._contract(required, extra)
        self._check_target(namespace, uid, required + extra, starts, expires, policy, now)
        try:
            return plan_frontier(policy['commands'], policy['containers'], required, extra)
        except ValueError as exc:
            raise AuthorizationError(str(exc)) from exc

    @staticmethod
    def _plan_key(credentials):
        return tuple(sorted((tuple(sorted(cred['commands'])), tuple(sorted(cred['containers'])))
                            for cred in credentials))

    def _select_plan(self, plans, selected):
        if isinstance(selected, int) and not isinstance(selected, bool):
            if not 0 <= selected < len(plans):
                raise AuthorizationError('selected plan index outside frontier')
            return plans[selected]
        if isinstance(selected, dict) and 'credentials' in selected:
            selected = selected['credentials']
        try:
            wanted = []
            for item in selected:
                if isinstance(item, dict):
                    commands, containers = item['commands'], item['containers']
                else:
                    commands, containers = item
                wanted.append((tuple(sorted(commands)), tuple(sorted(containers))))
        except (TypeError, ValueError, KeyError) as exc:
            raise AuthorizationError('selected ranges are not on the non-dominated frontier') from exc
        wanted = tuple(sorted(wanted))
        for plan in plans:
            if self._plan_key(plan['credentials']) == wanted:
                return plan
        raise AuthorizationError('selected ranges are not on the non-dominated frontier')

    def issue_compact_bundle(self, bundle, namespace, uid, required, extra,
                             starts, expires, policy, now, selected):
        """Issue the applicant-selected frontier plan as real credentials.

        The contract and the chosen ranges are re-verified against the policy
        at issuance time; nothing is signed for a plan that no longer fits.
        Re-issuing the same bundle identity replays idempotently, while the
        same bundle name carrying different ranges is rejected.
        """
        required, extra = self._contract(required, extra)
        plans = self.plan_compact_bundle(namespace, uid, required, extra,
                                         starts, expires, policy, now)
        chosen = self._select_plan(plans, selected)
        ranges = [[list(cred['commands']), list(cred['containers'])]
                  for cred in chosen['credentials']]
        request = json.dumps(dict(kind='compact', namespace=namespace, pod_uid=uid,
                                  required=required, extra=extra,
                                  starts=starts, expires=expires, ranges=ranges),
                             ensure_ascii=False, sort_keys=True)
        old = self.db.execute('SELECT * FROM debug_bundles WHERE bundle=?', (bundle,)).fetchone()
        if old:
            if old['request'] != request:
                raise AuthorizationError('bundle identity changed')
            return self.inspect_bundle(bundle)
        with self.db:
            self.db.execute('INSERT INTO debug_bundles VALUES (?,?,NULL)', (bundle, request))
        for i, (commands, containers) in enumerate(ranges):
            gid = f'{bundle}:rect:{i}'
            self.issue(dict(grant_id=gid, version=1, namespace=namespace, pod_uid=uid,
                            commands=commands, containers=containers, starts_at=starts,
                            expires_at=expires), policy, now)
            with self.db:
                self.db.execute('INSERT INTO bundle_grants VALUES (?,?,?,?)',
                                (bundle, gid, json.dumps(commands), json.dumps(containers)))
        return self.inspect_bundle(bundle)

    def inspect_bundle(self, bundle):
        header = self.db.execute('SELECT * FROM debug_bundles WHERE bundle=?', (bundle,)).fetchone()
        if header is None:
            raise AuthorizationError('bundle not found')
        request = json.loads(header['request'])
        slots = [dict(r) for r in
                 self.db.execute('SELECT * FROM bundle_slots WHERE bundle=? ORDER BY grant_id', (bundle,))]
        rects = [dict(grant_id=r['grant_id'], commands=json.loads(r['commands']),
                      containers=json.loads(r['containers']))
                 for r in self.db.execute('SELECT * FROM bundle_grants WHERE bundle=? ORDER BY grant_id',
                                          (bundle,))]
        contract = None
        if isinstance(request, dict) and request.get('kind') == 'compact':
            contract = dict(required=[tuple(pair) for pair in request['required']],
                            extra=[tuple(pair) for pair in request['extra']])
        if rects:
            kind, credentials = 'compact', rects
        else:
            kind = 'literal'
            credentials = [dict(grant_id=slot['grant_id'], commands=[slot['command']],
                                containers=[slot['container']]) for slot in slots]
        consumed = self.db.execute('SELECT * FROM bundle_consumption WHERE bundle=?',
                                   (bundle,)).fetchone()
        return dict(bundle=bundle, spent_by=header['spent_by'], kind=kind, contract=contract,
                    alternatives=slots, credentials=credentials,
                    consumed=dict(consumed) if consumed else None)

    def consume(self, grant_id, version, session_id, now, command, container, pod_uid):
        slot = self.db.execute('SELECT * FROM bundle_slots WHERE grant_id=?', (grant_id,)).fetchone()
        rect = None if slot else self.db.execute(
            'SELECT * FROM bundle_grants WHERE grant_id=?', (grant_id,)).fetchone()
        if slot is None and rect is None:
            return super().consume(grant_id, version, session_id, now, command, container, pod_uid)
        if slot is not None:
            bundle = slot['bundle']
            # All supported slots are singletons. No rectangle coalescing is provided.
            if (slot['command'], slot['container']) != (command, container):
                raise AuthorizationError('command/container differs from literal alternative')
        else:
            bundle = rect['bundle']
            if (command not in json.loads(rect['commands'])
                    or container not in json.loads(rect['containers'])):
                raise AuthorizationError('command/container outside credential range')
        pair = self.db.execute('SELECT 1 FROM bundle_pair_revocations '
                               'WHERE bundle=? AND command=? AND container=?',
                               (bundle, command, container)).fetchone()
        if pair:
            raise AuthorizationError('command/container pair revoked within bundle')
        header = self.inspect_bundle(bundle)
        if header['spent_by'] not in (None, session_id):
            raise AuthorizationError('one bundle permits only one actual session')
        spent = self.db.execute('SELECT * FROM bundle_consumption WHERE bundle=?',
                                (bundle,)).fetchone()
        if spent and (spent['session_id'] != session_id or spent['grant_id'] != grant_id
                      or spent['command'] != command or spent['container'] != container):
            # A legitimate retry replays the original credential and pair only;
            # the same session may not switch to another combination.
            raise AuthorizationError('one bundle permits only one actual session')
        grant = super().consume(grant_id, version, session_id, now, command, container, pod_uid)
        with self.db:
            updated = self.db.execute('UPDATE debug_bundles SET spent_by=? WHERE bundle=? '
                                      'AND (spent_by IS NULL OR spent_by=?)',
                                      (session_id, bundle, session_id))
            if updated.rowcount != 1:
                raise AuthorizationError('another session consumed the bundle')
            if spent is None:
                self.db.execute('INSERT INTO bundle_consumption VALUES (?,?,?,?,?)',
                                (bundle, session_id, grant_id, command, container))
        return grant

    def revoke_pair(self, bundle, command, container, now, reason):
        slot = self.db.execute('SELECT * FROM bundle_slots WHERE bundle=? AND command=? AND container=?',
                               (bundle, command, container)).fetchone()
        if slot is not None:
            return self.revoke(slot['grant_id'], 1, now, reason)
        header = self.db.execute('SELECT spent_by FROM debug_bundles WHERE bundle=?',
                                 (bundle,)).fetchone()
        if header is None:
            raise AuthorizationError('bundle not found')
        covering = [r for r in
                    self.db.execute('SELECT * FROM bundle_grants WHERE bundle=?', (bundle,))
                    if command in json.loads(r['commands']) and container in json.loads(r['containers'])]
        if not covering:
            raise AuthorizationError('pair outside issued credential ranges')
        old = self.db.execute('SELECT * FROM bundle_pair_revocations '
                              'WHERE bundle=? AND command=? AND container=?',
                              (bundle, command, container)).fetchone()
        if old:
            if old['revoked_at'] != now or old['reason'] != reason:
                raise AuthorizationError('conflicting revocation evidence')
            return dict(old)
        record = dict(bundle=bundle, command=command, container=container,
                      revoked_at=now, reason=reason)
        with self.db:
            self.db.execute('INSERT INTO bundle_pair_revocations VALUES (?,?,?,?,?)',
                            (bundle, command, container, now, reason))
        return record

    def pair_revocations(self, bundle):
        return [dict(r) for r in self.db.execute(
            'SELECT * FROM bundle_pair_revocations WHERE bundle=? ORDER BY command,container',
            (bundle,))]

    def revoked_pair_scopes(self, bundle):
        """Actual (grant, command, container) scopes closed by in-group pair revocations."""
        scopes = []
        rects = list(self.db.execute('SELECT * FROM bundle_grants WHERE bundle=?', (bundle,)))
        for pair in self.pair_revocations(bundle):
            for rect in rects:
                if (pair['command'] in json.loads(rect['commands'])
                        and pair['container'] in json.loads(rect['containers'])):
                    scopes.append(dict(grant_id=rect['grant_id'], command=pair['command'],
                                       container=pair['container'], revoked_at=pair['revoked_at']))
        return scopes
