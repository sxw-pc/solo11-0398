import json
import sqlite3
import unittest
from cloudlab.authorization import AuthorizationError
from cloudlab.bundles import BundleBook
from cloudlab.sessions import SessionBook
from cloudlab.evidence import EvidenceBook


COMMANDS = ['inspect', 'read', 'write']
CONTAINERS = ['a', 'b', 'c']
REQUIRED = [('inspect', 'b'), ('inspect', 'c'), ('read', 'a'),
            ('read', 'c'), ('write', 'a'), ('write', 'b')]
EXTRA = [('inspect', 'a'), ('read', 'b'), ('write', 'c')]


def cells_of(credentials):
    return {(command, container) for cred in credentials
            for command in cred['commands'] for container in cred['containers']}


class CompactBundleTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.book = BundleBook(self.db)
        self.sessions = SessionBook(self.db, self.book)
        self.evidence = EvidenceBook(self.db, self.sessions)
        self.policy = dict(namespaces=['test'], pod_uid='p', commands=list(COMMANDS),
                           containers=list(CONTAINERS), max_duration=20)
        self.pod = dict(uid='p', restart_epoch=1, phase='Running', containers=list(CONTAINERS))

    def tearDown(self):
        self.db.close()

    def plan(self, **overrides):
        args = dict(namespace='test', uid='p', required=REQUIRED, extra=EXTRA,
                    starts=0, expires=10, policy=self.policy, now=0)
        args.update(overrides)
        return self.book.plan_compact_bundle(**args)

    def issue(self, selected, bundle='compact', **overrides):
        args = dict(bundle=bundle, namespace='test', uid='p', required=REQUIRED, extra=EXTRA,
                    starts=0, expires=10, policy=self.policy, now=0, selected=selected)
        args.update(overrides)
        return self.book.issue_compact_bundle(**args)

    def grants_of(self, bundle):
        return self.db.execute(
            'SELECT * FROM grant_credentials WHERE grant_id LIKE ? ORDER BY grant_id',
            (f'{bundle}:%',)).fetchall()

    def start(self, grant_id, command, container, sid, now=1):
        return self.sessions.start(dict(session_id=sid, grant_id=grant_id, grant_version=1,
                                        command=command, container=container, writable=False),
                                   self.pod, now)

    def test_frontier_lists_three_non_dominated_plans_with_ranges(self):
        plans = self.plan()
        self.assertEqual([(p['credential_count'], p['extra_count']) for p in plans],
                         [(1, 3), (2, 1), (3, 0)])
        required, allowed = set(REQUIRED), set(REQUIRED) | set(EXTRA)
        for plan in plans:
            union = cells_of(plan['credentials'])
            self.assertLessEqual(required, union)
            self.assertLessEqual(union, allowed)
            self.assertEqual(sorted(union & set(EXTRA)), sorted(plan['extra_pairs']))
            self.assertEqual(len(union & set(EXTRA)), plan['extra_count'])

    def test_two_credential_plan_counts_shared_extra_once(self):
        plan = self.plan()[1]
        self.assertEqual(plan['credentials'], [
            dict(commands=['inspect', 'read'], containers=['a', 'c']),
            dict(commands=['inspect', 'write'], containers=['a', 'b'])])
        per_credential = [(c, k) for cred in plan['credentials']
                          for c in cred['commands'] for k in cred['containers']]
        self.assertEqual(per_credential.count(('inspect', 'a')), 2)
        self.assertEqual(plan['extra_pairs'], [('inspect', 'a')])
        self.assertEqual(plan['extra_count'], 1)

    def test_joint_cover_search_not_per_axis_merge(self):
        plans = self.plan(required=[('inspect', 'a'), ('inspect', 'b'), ('read', 'a')],
                          extra=[('read', 'b')])
        self.assertEqual([(p['credential_count'], p['extra_count']) for p in plans],
                         [(1, 1), (2, 0)])
        self.assertEqual(cells_of(plans[1]['credentials']),
                         {('inspect', 'a'), ('inspect', 'b'), ('read', 'a')})

    def test_planning_consumes_no_permission(self):
        self.plan()
        for table in ('debug_bundles', 'bundle_grants', 'grant_requests', 'grant_credentials'):
            self.assertEqual(self.db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 0)

    def test_group_capped_at_nine_combinations(self):
        wide = dict(self.policy, commands=['inspect', 'read', 'write', 'erase'])
        required = REQUIRED + [('inspect', 'a')]
        extra = [('read', 'b'), ('write', 'c'), ('erase', 'a')]
        self.assertEqual(len(required) + len(extra), 10)
        with self.assertRaises(AuthorizationError):
            self.plan(required=required, extra=extra, policy=wide)

    def test_contract_overlap_rejected(self):
        with self.assertRaises(AuthorizationError):
            self.plan(required=REQUIRED, extra=EXTRA + [REQUIRED[0]])

    def test_precise_plan_issues_exact_scopes_and_rejects_extra_pair(self):
        bundle = self.issue(selected=2)
        self.assertEqual(bundle['kind'], 'compact')
        self.assertEqual(bundle['contract']['required'], sorted(map(tuple, REQUIRED)))
        self.assertEqual(bundle['contract']['extra'], sorted(map(tuple, EXTRA)))
        rows = self.grants_of('compact')
        self.assertEqual(len(rows), 3)  # no shadow credentials beside the plan
        scopes = sorted((json.loads(r['approved_commands']), json.loads(r['approved_containers']))
                        for r in rows)
        self.assertEqual(scopes, [(['inspect'], ['b', 'c']), (['read'], ['a', 'c']),
                                  (['write'], ['a', 'b'])])
        with self.assertRaises(AuthorizationError):
            self.book.consume('compact:rect:0', 1, 's', 1, 'inspect', 'a', 'p')
        self.assertIsNone(self.book.inspect_bundle('compact')['spent_by'])
        session = self.start('compact:rect:0', 'inspect', 'b', 's')
        self.assertEqual(session.status, 'active')

    def test_full_rectangle_opens_extra_pair_as_the_single_session(self):
        self.issue(selected=0)
        rows = self.grants_of('compact')
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0]['approved_commands']), COMMANDS)
        self.assertEqual(json.loads(rows[0]['approved_containers']), CONTAINERS)
        gid = rows[0]['grant_id']
        session = self.start(gid, 'inspect', 'a', 'only')
        self.assertEqual(session.status, 'active')
        with self.assertRaises(AuthorizationError):
            self.book.consume(gid, 1, 'other', 1, 'read', 'a', 'p')
        retry = self.book.consume(gid, 1, 'only', 1, 'inspect', 'a', 'p')
        self.assertEqual(retry.status, 'active')
        self.assertEqual(self.book.inspect_bundle('compact')['spent_by'], 'only')

    def test_middle_plan_two_credentials_share_one_consumption(self):
        self.issue(selected=1)
        rows = self.grants_of('compact')
        self.assertEqual(len(rows), 2)
        scopes = {r['grant_id']: (json.loads(r['approved_commands']),
                                  json.loads(r['approved_containers'])) for r in rows}
        self.assertEqual(scopes['compact:rect:0'], (['inspect', 'read'], ['a', 'c']))
        self.assertEqual(scopes['compact:rect:1'], (['inspect', 'write'], ['a', 'b']))
        self.start('compact:rect:0', 'inspect', 'c', 's')
        with self.assertRaises(AuthorizationError):
            self.book.consume('compact:rect:1', 1, 't', 1, 'write', 'a', 'p')
        with self.assertRaises(AuthorizationError):
            self.book.consume('compact:rect:0', 1, 't', 1, 'read', 'a', 'p')
        self.assertEqual(self.book.inspect_bundle('compact')['spent_by'], 's')

    def test_consumed_session_cannot_switch_credential_or_pair(self):
        self.issue(selected=1)
        self.start('compact:rect:0', 'inspect', 'c', 's')
        # Same session on another credential of the group is not a retry.
        with self.assertRaises(AuthorizationError):
            self.book.consume('compact:rect:1', 1, 's', 1, 'write', 'a', 'p')
        # Same session on the same credential but a different pair is not a retry.
        with self.assertRaises(AuthorizationError):
            self.book.consume('compact:rect:0', 1, 's', 1, 'read', 'a', 'p')
        # The legitimate retry replays the original credential and pair.
        retry = self.book.consume('compact:rect:0', 1, 's', 1, 'inspect', 'c', 'p')
        self.assertEqual(retry.status, 'active')
        consumed = self.book.inspect_bundle('compact')['consumed']
        self.assertEqual(consumed['grant_id'], 'compact:rect:0')
        self.assertEqual((consumed['command'], consumed['container']), ('inspect', 'c'))

    def test_policy_change_blocks_issuing_planned_bundle(self):
        chosen = self.plan()[0]
        with self.assertRaises(AuthorizationError):
            self.issue(selected=chosen, policy=dict(self.policy, commands=['inspect', 'read']))
        with self.assertRaises(AuthorizationError):
            self.issue(selected=chosen, policy=dict(self.policy, max_duration=5))
        with self.assertRaises(AuthorizationError):
            self.issue(selected=chosen, policy=dict(self.policy, pod_uid='other'))
        self.assertIsNone(self.db.execute(
            'SELECT * FROM debug_bundles WHERE bundle=?', ('compact',)).fetchone())
        self.assertEqual(list(self.grants_of('compact')), [])

    def test_issued_bundle_queryable_and_identity_pinned(self):
        issued = self.issue(selected=1)
        again = self.issue(selected=[[['write', 'inspect'], ['a', 'b']],
                                     [['read', 'inspect'], ['a', 'c']]])
        self.assertEqual(again, issued)
        creds = {c['grant_id']: c for c in again['credentials']}
        self.assertEqual(creds['compact:rect:0']['commands'], ['inspect', 'read'])
        self.assertEqual(creds['compact:rect:0']['containers'], ['a', 'c'])
        self.assertEqual(creds['compact:rect:1']['commands'], ['inspect', 'write'])
        self.assertEqual(creds['compact:rect:1']['containers'], ['a', 'b'])
        with self.assertRaises(AuthorizationError):
            self.issue(selected=0)
        with self.assertRaises(AuthorizationError):
            self.issue(selected=1, required=REQUIRED[:5])

    def test_selection_outside_frontier_rejected(self):
        with self.assertRaises(AuthorizationError):
            self.issue(selected=[[['inspect', 'read', 'write'], ['a', 'b']]])
        with self.assertRaises(AuthorizationError):
            self.issue(selected=7)
        self.assertEqual(list(self.grants_of('compact')), [])

    def test_pair_revocation_scopes_execution_and_evidence(self):
        self.issue(selected=0)
        gid = 'compact:rect:0'
        self.book.revoke_pair('compact', 'inspect', 'a', 2, 'inspect/a withdrawn')
        # The merged credential itself stays active; only that pair is closed.
        self.assertEqual(self.book.get(gid, 1).status, 'active')
        with self.assertRaises(AuthorizationError):
            self.book.consume(gid, 1, 'x', 3, 'inspect', 'a', 'p')
        # A sibling pair on the same credential still starts and seals legally.
        self.start(gid, 'inspect', 'b', 's', now=3)
        self.evidence.append('s', 1, 4, 'first')
        self.evidence.append('s', 2, 5, 'second')
        self.assertEqual(self.evidence.seal('s', 2).status, 'sealed')
        # Revoking the actually consumed pair closes its later execution.
        self.book.revoke_pair('compact', 'inspect', 'b', 6, 'consumed pair withdrawn')
        closed = self.sessions.close_revoked_pairs(self.book.revoked_pair_scopes('compact'), 6)
        self.assertEqual(closed, ['s'])
        self.evidence.append('s', 3, 7, 'late execution')
        self.assertEqual(self.evidence.seal('s', 3).status, 'violating')
        violation = self.db.execute('SELECT * FROM audit_violations WHERE session_id=?',
                                    ('s',)).fetchone()
        self.assertEqual(violation['grant_id'], gid)
        self.assertEqual(violation['revoked_at'], 6)
        # The legal seal and the consumption record are never rewritten.
        seals = self.db.execute('SELECT status FROM evidence_seals WHERE session_id=? '
                                'ORDER BY seal_version', ('s',)).fetchall()
        self.assertEqual([row['status'] for row in seals], ['sealed', 'violating'])
        self.assertEqual(self.db.execute('SELECT consumed_by FROM grant_credentials '
                                         'WHERE grant_id=?', (gid,)).fetchone()['consumed_by'], 's')
        self.assertEqual(self.book.inspect_bundle('compact')['spent_by'], 's')

    def test_pair_revocation_does_not_mark_other_pairs_fragments(self):
        self.issue(selected=0)
        gid = 'compact:rect:0'
        self.book.revoke_pair('compact', 'inspect', 'a', 2, 'inspect/a withdrawn')
        self.start(gid, 'inspect', 'b', 's', now=3)
        self.evidence.append('s', 1, 4, 'legal output')
        self.assertEqual(self.evidence.seal('s', 1).status, 'sealed')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM audit_violations').fetchone()[0], 0)

    def test_revoke_pair_outside_issued_scope_rejected(self):
        self.issue(selected=2)  # precise plan opens no extra pair
        with self.assertRaises(AuthorizationError):
            self.book.revoke_pair('compact', 'inspect', 'a', 2, 'not issued')
        self.assertEqual(self.book.pair_revocations('compact'), [])

    def test_pair_revocation_idempotent_and_conflict_rejected(self):
        self.issue(selected=0)
        first = self.book.revoke_pair('compact', 'inspect', 'a', 2, 'withdrawn')
        self.assertEqual(self.book.revoke_pair('compact', 'inspect', 'a', 2, 'withdrawn'), first)
        with self.assertRaises(AuthorizationError):
            self.book.revoke_pair('compact', 'inspect', 'a', 3, 'different')

    def test_native_revocation_closes_entire_credential(self):
        self.issue(selected=0)
        gid = 'compact:rect:0'
        self.book.revoke(gid, 1, 2, 'credential withdrawn')
        for pair in [('inspect', 'b'), ('write', 'c')]:
            with self.assertRaises(AuthorizationError):
                self.book.consume(gid, 1, 's', 3, pair[0], pair[1], 'p')

    def test_literal_and_compact_bundles_coexist(self):
        literal = self.book.issue_bundle('choice', 'test', 'p', [('read', 'a'), ('write', 'b')],
                                         0, 10, self.policy, 0)
        self.assertEqual(literal['kind'], 'literal')
        self.assertEqual(len(literal['alternatives']), 2)
        self.assertEqual(len(literal['credentials']), 2)
        compact = self.issue(selected=0)
        self.assertEqual(compact['kind'], 'compact')
        self.assertEqual(len(self.grants_of('choice')), 2)
        self.assertEqual(len(self.grants_of('compact')), 1)


if __name__ == '__main__':
    unittest.main()
