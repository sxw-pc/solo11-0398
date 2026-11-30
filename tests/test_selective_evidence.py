"""Selective, independently verifiable disclosure of sealed evidence.

Acceptance world: one session with eight UTF-8 segments, two recipients
(an internal auditor and an external tool), and three seal versions.  The
first seal covers exactly three segments — diagnosis, short passphrase and
handling result — and is the one audited for ordinals 1 and 3 only.
"""

import copy
import json
import pathlib
import sqlite3
import tempfile
import unittest

from cloudlab.authorization import GrantBook, ReadPermitError
from cloudlab.evidence import EvidenceBook, EvidenceError, verify_published
from cloudlab.sessions import SessionBook


SEG1 = 'diagnostic: namespace=prod pod_uid=pod-7 phase=Running'
SEG2 = 'passphrase: swordfish-7'
SEG3 = '处置结果：重启已由操作员安排 by operator'
EXTRA = ['附加四', 'extra-five', '额外六', 'extra-seven', '附加八 ✅']


class SelectiveEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = sqlite3.connect(str(pathlib.Path(self.tmp.name) / 'selective.sqlite'))
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.grants = GrantBook(self.db)
        self.sessions = SessionBook(self.db, self.grants)
        self.evidence = EvidenceBook(self.db, self.sessions)
        self.policy = dict(namespaces=['prod'], pod_uid='pod-7',
                           commands=['read'], containers=['app'], max_duration=30)
        self.pod = dict(uid='pod-7', restart_epoch=4, phase='Running', containers=['app'])
        self._start('s-main', 'g-main')
        for ordinal in (1, 2, 3):
            self.evidence.append('s-main', ordinal, 13 + ordinal, (SEG1, SEG2, SEG3)[ordinal - 1])
        self.seal1 = self.evidence.seal('s-main', 3)
        # Append output twice more, each time forming a new seal version.
        for ordinal, payload in enumerate(EXTRA[:3], start=4):
            self.evidence.append('s-main', ordinal, 13 + ordinal, payload)
        self.seal2 = self.evidence.seal('s-main', 6)
        for ordinal, payload in enumerate(EXTRA[3:], start=7):
            self.evidence.append('s-main', ordinal, 13 + ordinal, payload)
        self.seal3 = self.evidence.seal('s-main', 8)
        self.pin1 = self.evidence.seal_attestation('s-main', 1)['published_root']
        self.pin2 = self.evidence.seal_attestation('s-main', 2)['published_root']
        self.pin3 = self.evidence.seal_attestation('s-main', 3)['published_root']
        self.grants.issue_read_permit(
            dict(permit_id='p-int', recipient='auditor-int', session_id='s-main',
                 seal_version=1, audience='internal', ordinals=[1, 2, 3]), now=100)
        self.grants.issue_read_permit(
            dict(permit_id='p-int-narrow', recipient='auditor-int', session_id='s-main',
                 seal_version=1, audience='internal', ordinals=[1, 3]), now=100)
        self.grants.issue_read_permit(
            dict(permit_id='p-ext', recipient='tool-ext', session_id='s-main',
                 seal_version=1, audience='external', ordinals=[1, 3]), now=100)
        self.grants.issue_read_permit(
            dict(permit_id='p-ext-b', recipient='tool-ext-b', session_id='s-main',
                 seal_version=1, audience='external', ordinals=[1, 3]), now=100)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    # -- helpers -------------------------------------------------------
    def _start(self, session_id, grant_id):
        request = dict(grant_id=grant_id, version=1, namespace='prod', pod_uid='pod-7',
                       commands=['read'], containers=['app'], starts_at=10, expires_at=30)
        self.assertEqual(self.grants.issue(request, self.policy, now=12).status, 'active')
        self.sessions.start(dict(session_id=session_id, grant_id=grant_id, grant_version=1,
                                 container='app', command='read', writable=False),
                            self.pod, now=13)

    def _fetch(self, permit_id='p-ext', recipient='tool-ext', ordinals=(1, 3),
               session_id='s-main', seal_version=1, now=100):
        return self.evidence.deliver_local(self.grants, permit_id, recipient,
                                           session_id, seal_version, ordinals, now)

    def _payloads(self, package):
        return {item['ordinal']: item['payload'] for item in package['segments']}

    # -- the three-segment acceptance ---------------------------------
    def test_portion_package_verifies_offline_without_database(self):
        package = self._fetch()
        self.assertEqual([s['ordinal'] for s in package['segments']], [1, 3])
        self.assertEqual(package['audience'], 'external')
        result = verify_published(package['proof'], 's-main', (1, 3),
                                  self.pin1, self._payloads(package))
        self.assertEqual(result['ordinals'], [1, 3])
        self.assertEqual(result['seal_version'], 1)
        self.assertEqual(result['expected_segments'], 3)
        self.assertEqual(result['published_root'], self.pin1)

    def test_db_side_verification_matches_pinned_attestation(self):
        result = self.evidence.verify_pair('s-main', 1, (1, 3),
                                           {1: SEG1, 3: SEG3}, self.pin1)
        self.assertEqual(result['published_root'], self.pin1)
        with self.assertRaises(EvidenceError):
            self.evidence.verify_pair('s-main', 1, (1, 3), {1: SEG1, 3: SEG3},
                                      expected_published_root=self.pin3)
        with self.assertRaises(EvidenceError):
            verify_published(self._fetch()['proof'],
                             's-main', (1, 3), '')

    def test_swapped_ordinals_and_payloads_fail(self):
        proof = self._fetch()['proof']
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-main', (3, 1), self.pin1, {1: SEG1, 3: SEG3})
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-main', (1, 3), self.pin1, {1: SEG3, 3: SEG1})
        with self.assertRaises(EvidenceError):
            self.evidence.verify_pair('s-main', 1, (1, 3), {1: SEG3, 3: SEG1})

    def test_fragment_from_another_session_fails(self):
        self._start('s-other', 'g-other')
        self.evidence.append('s-other', 1, 14, 'another session diagnosis')
        other = self.evidence.seal('s-other', 1)
        self.assertEqual(other.status, 'sealed')
        with self.assertRaises(EvidenceError):
            verify_published(self._fetch()['proof'], 's-main', (1, 3), self.pin1,
                             {1: 'another session diagnosis', 3: SEG3})
        foreign = self.evidence.build_portion_proof('s-other', 1, (1,))
        with self.assertRaises(EvidenceError):
            verify_published(foreign, 's-main', (1,), self.pin1)

    def test_changing_expected_segment_count_fails(self):
        proof = copy.deepcopy(self._fetch()['proof'])
        proof['expected_segments'] = 4
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-main', (1, 3), self.pin1, {1: SEG1, 3: SEG3})
        forged = copy.deepcopy(self._fetch()['proof'])
        forged['tree_size'] = 2
        with self.assertRaises(EvidenceError):
            verify_published(forged, 's-main', (1, 3), self.pin1, {1: SEG1, 3: SEG3})

    def test_proof_from_another_seal_version_fails(self):
        proof_v1 = self._fetch()['proof']
        with self.assertRaises(EvidenceError):
            verify_published(proof_v1, 's-main', (1, 3), self.pin3, {1: SEG1, 3: SEG3})
        self.assertNotEqual(self.pin1, self.pin3)
        with self.assertRaises(ReadPermitError):
            self._fetch(seal_version=3)

    def test_undisclosed_passphrase_never_leaves_and_cannot_be_guessed(self):
        package = self._fetch()
        serialised = json.dumps(package, ensure_ascii=False)
        self.assertNotIn(SEG2, serialised)
        self.assertNotIn('swordfish', serialised)
        self.assertEqual({s['ordinal'] for s in package['segments']}, {1, 3})
        leaves = package['proof']['leaves']
        self.assertEqual([leaf['ordinal'] for leaf in leaves], [1, 3])
        # Only openings for disclosed ordinals; no digest, nonce or leaf
        # commitment for ordinal 2 is present.
        self.assertTrue({1, 3} == {leaf['ordinal'] for leaf in leaves})
        import hashlib
        candidates = [SEG2, 'wrong', 'swordfish']
        leaked_values = set()
        for leaf in leaves:
            leaked_values.update({leaf['payload_digest'], leaf['blind'], leaf['leaf_hash']})
        for step in (step for leaf in leaves for step in leaf['path']):
            if step['hash']:
                leaked_values.add(step['hash'])
        for candidate in candidates:
            digest = hashlib.sha256(candidate.encode('utf-8')).hexdigest()
            self.assertNotIn(digest, leaked_values)
            self.assertNotIn(candidate, serialised)

    def test_forged_leaf_for_undisclosed_ordinal_is_rejected(self):
        proof = copy.deepcopy(self._fetch()['proof'])
        # Try to smuggle ordinal 2 by reusing a sibling hash as a leaf opening.
        sibling = next(step['hash'] for step in proof['leaves'][0]['path'] if step['hash'])
        proof['leaves'].append({'ordinal': 2, 'payload_digest': '00' * 32,
                                'blind': '00' * 32, 'leaf_hash': sibling, 'path': []})
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-main', (1, 2, 3), self.pin1)
        # A fabricated but internally consistent proof cannot pass without pin.
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-main', (1, 2, 3), '')
        # Pin is also required for an otherwise well-formed proof.
        good = copy.deepcopy(self._fetch()['proof'])
        with self.assertRaises(EvidenceError):
            verify_published(good, 's-main', (1, 3), None)

    # -- completeness and gaps ----------------------------------------
    def test_gap_snapshot_cannot_be_signed_as_complete_history(self):
        self._start('s-gap', 'g-gap')
        self.evidence.append('s-gap', 1, 14, 'one')
        self.evidence.append('s-gap', 3, 15, 'three')
        self.evidence.append('s-gap', 4, 16, 'four')
        gap = self.evidence.seal('s-gap', 4)
        self.assertEqual(gap.status, 'incomplete')
        self.assertEqual(gap.missing, (2,))
        with self.assertRaises(EvidenceError):
            self.evidence.seal_attestation('s-gap', 1)
        with self.assertRaises(EvidenceError):
            self.evidence.build_portion_proof('s-gap', 1, (1, 3))
        self.evidence.append('s-gap', 2, 17, 'two')
        complete = self.evidence.seal('s-gap', 4)
        self.assertEqual(complete.status, 'sealed')
        pin = self.evidence.seal_attestation('s-gap', 2)['published_root']
        proof = self.evidence.build_portion_proof('s-gap', 2, (1, 3),
                                                  {1: 'one', 3: 'three'})
        verify_published(proof, 's-gap', (1, 3), pin, {1: 'one', 3: 'three'})

    def test_duplicate_content_at_different_ordinals_proves_each_position(self):
        self._start('s-dup', 'g-dup')
        for ordinal, payload in enumerate(['alpha', 'repeat me', 'beta', 'repeat me'], 1):
            self.evidence.append('s-dup', ordinal, 13 + ordinal, payload)
        self.assertEqual(self.evidence.seal('s-dup', 4).status, 'sealed')
        pin = self.evidence.seal_attestation('s-dup', 1)['published_root']
        proof = self.evidence.build_portion_proof('s-dup', 1, (2, 4),
                                                  {2: 'repeat me', 4: 'repeat me'})
        verify_published(proof, 's-dup', (2, 4), pin, {2: 'repeat me', 4: 'repeat me'})
        self.assertNotEqual(proof['leaves'][0]['leaf_hash'], proof['leaves'][1]['leaf_hash'])
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-dup', (2, 4), pin, {2: 'beta', 4: 'repeat me'})

    # -- two trust boundaries -----------------------------------------
    def test_internal_auditor_gets_original_external_tool_does_not(self):
        internal = self.evidence.audit_export(self.grants, 'p-int', 'auditor-int',
                                              's-main', 1, 'internal', 100)
        self.assertTrue(internal['full_original'])
        self.assertEqual([s['ordinal'] for s in internal['segments']], [1, 2, 3])
        self.assertIn(SEG2, json.dumps(internal, ensure_ascii=False))
        self.assertTrue(internal['matches_original'])
        self.assertEqual(internal['recomputed_content_digest'], self.seal1.content_digest)
        external = self._fetch()
        self.assertFalse(external['full_original'])
        self.assertNotIn(SEG2, json.dumps(external, ensure_ascii=False))

    def test_external_tool_cannot_impersonate_internal_auditor(self):
        with self.assertRaises(ReadPermitError):
            self.evidence.audit_export(self.grants, 'p-ext', 'tool-ext',
                                       's-main', 1, 'internal', 100)
        with self.assertRaises(ReadPermitError):
            self.evidence.audit_export(self.grants, 'p-int', 'tool-ext',
                                       's-main', 1, 'internal', 100)
        with self.assertRaises(ReadPermitError):
            self.evidence.audit_export(self.grants, 'p-ext', 'auditor-int',
                                       's-main', 1, 'external', 100)
        self.assertFalse(self._fetch()['full_original'])

    def test_execution_grant_and_public_verification_do_not_grant_reads(self):
        # The 'read' execution grant has been consumed by the session owner,
        # yet it confers no portion read permission.
        self.assertEqual(self.grants.get('g-main', 1).status, 'active')
        with self.assertRaises(ReadPermitError):
            self._fetch(permit_id='g-main', recipient='s-main')
        permit_ids = {row['permit_id'] for row in self.db.execute('SELECT permit_id FROM read_permits')}
        self.assertEqual(permit_ids, {'p-int', 'p-int-narrow', 'p-ext', 'p-ext-b'})
        # A valid public verification does not widen the permit either.
        self._fetch()
        with self.assertRaises(ReadPermitError):
            self._fetch(ordinals=(1, 2, 3))

    # -- revocation and independent recipients ------------------------
    def test_revocation_blocks_refetch_and_extension_but_keeps_old_package(self):
        package = self._fetch()
        seal_rows_before = [tuple(row) for row in self.db.execute(
            'SELECT * FROM evidence_seals ORDER BY seal_version')]
        grant_before = self.grants.get('g-main', 1)
        self.grants.revoke_read_permit('p-ext', 200, 'review complete')
        with self.assertRaises(ReadPermitError):
            self._fetch()
        with self.assertRaises(ReadPermitError):
            self._fetch(ordinals=(3,))
        with self.assertRaises(ReadPermitError):
            self._fetch(ordinals=(1, 3, 5))
        # Already delivered plaintext cannot be recalled, but the package's
        # original seal attribution is unchanged by revocation.
        verify_published(package['proof'], 's-main', (1, 3),
                         self.pin1, self._payloads(package))
        seal_rows_after = [tuple(row) for row in self.db.execute(
            'SELECT * FROM evidence_seals ORDER BY seal_version')]
        self.assertEqual(seal_rows_before, seal_rows_after)
        self.assertEqual(grant_before, self.grants.get('g-main', 1))

    def test_second_recipient_keeps_same_scope_after_first_revoked(self):
        first = self._fetch()
        self.grants.revoke_read_permit('p-ext', 200, 'external tool retired')
        with self.assertRaises(ReadPermitError):
            self._fetch()
        second = self._fetch(permit_id='p-ext-b', recipient='tool-ext-b')
        self.assertEqual(second['proof']['published_root'], first['proof']['published_root'])
        verify_published(second['proof'], 's-main', (1, 3),
                         self.pin1, self._payloads(second))
        self.assertEqual(self.grants.get('g-main', 1).status, 'active')
        self.assertEqual(self.evidence.verify('s-main').status, 'sealed')
        self.assertEqual(self.evidence.seal_attestation('s-main', 1)['published_root'],
                         self.pin1)

    # -- old seal vs new seal -----------------------------------------
    def test_old_package_proves_only_its_version_and_is_not_new_licence(self):
        old = self._fetch()
        self.assertEqual(old['proof']['expected_segments'], 3)
        self.assertEqual(self.pin1, old['proof']['published_root'])
        self.assertNotEqual(self.pin1, self.pin3)
        # The v1 package does not attest the v3 history.
        with self.assertRaises(EvidenceError):
            verify_published(old['proof'], 's-main', (1, 3),
                             self.pin3, self._payloads(old))
        # Permits are version scoped; the old permit is no licence for v3.
        v3_proof = self.evidence.build_portion_proof('s-main', 3, (1, 3))
        with self.assertRaises(EvidenceError):
            verify_published(v3_proof, 's-main', (1, 3), self.pin1, {1: SEG1, 3: SEG3})
        with self.assertRaises(ReadPermitError):
            self._fetch(permit_id='p-ext', recipient='tool-ext', seal_version=3)
        # The old package remains valid for its own version.
        verify_published(old['proof'], 's-main', (1, 3), self.pin1, self._payloads(old))
        self.assertEqual(self.evidence.seal_manifest('s-main', 1),
                         {1: old['proof']['leaves'][0]['payload_digest'],
                          2: self.evidence.seal_manifest('s-main', 1)[2],
                          3: old['proof']['leaves'][1]['payload_digest']})


    # -- empty and degenerate histories -------------------------------
    def test_empty_complete_seal_has_stable_attestation(self):
        self._start('s-empty', 'g-empty')
        self.assertEqual(self.evidence.seal('s-empty', 0).status, 'sealed')
        pin = self.evidence.seal_attestation('s-empty', 1)['published_root']
        self.assertEqual(self.evidence.seal_attestation('s-empty', 1)['expected_segments'], 0)
        with self.assertRaises(EvidenceError):
            self.evidence.build_portion_proof('s-empty', 1, (1,))
        # Re-sealing an unchanged empty history yields a distinct version pin.
        self.evidence.seal('s-empty', 0)
        self.assertNotEqual(self.evidence.seal_attestation('s-empty', 2)['published_root'], pin)

    def test_single_segment_and_out_of_scope_ordinal(self):
        self._start('s-one', 'g-one')
        self.evidence.append('s-one', 1, 14, 'only')
        self.evidence.seal('s-one', 1)
        pin = self.evidence.seal_attestation('s-one', 1)['published_root']
        proof = self.evidence.build_portion_proof('s-one', 1, (1,), {1: 'only'})
        verify_published(proof, 's-one', (1,), pin, {1: 'only'})
        with self.assertRaises(EvidenceError):
            self.evidence.build_portion_proof('s-one', 1, (2,))
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-one', (1,), pin, {1: 'different'})

    def test_permit_ordinals_must_stay_within_scope_at_export(self):
        with self.assertRaises(ReadPermitError):
            self._fetch(ordinals=(1, 2, 3))
        # An internal full-original permit always serves the original document
        # of its version, even when a narrower subset is requested.
        full = self.evidence.deliver_local(self.grants, 'p-int', 'auditor-int',
                                           's-main', 1, (1,), 100)
        self.assertTrue(full['full_original'])
        self.assertEqual(len(full['segments']), 3)
        with self.assertRaises(ReadPermitError):
            self._fetch(recipient='someone-else')
        with self.assertRaises(ReadPermitError):
            # A narrow internal permit is not a full-original contract.
            self.evidence.deliver_local(self.grants, 'p-int-narrow', 'auditor-int',
                                        's-main', 1, (1, 3), 100)
        internal = self.evidence.deliver_local(self.grants, 'p-int', 'auditor-int',
                                               's-main', 1, (1, 2, 3), 100)
        self.assertTrue(internal['full_original'])

    def test_eight_segment_version_proves_a_subset(self):
        proof = self.evidence.build_portion_proof(
            's-main', 3, (1, 3, 8), {1: SEG1, 3: SEG3, 8: EXTRA[4]})
        result = verify_published(proof, 's-main', (1, 3, 8), self.pin3,
                                  {1: SEG1, 3: SEG3, 8: EXTRA[4]})
        self.assertEqual(result['expected_segments'], 8)
        self.assertEqual(result['published_root'], self.pin3)
        # Same ordinals under the older pin do not verify.
        with self.assertRaises(EvidenceError):
            verify_published(proof, 's-main', (1, 3, 8), self.pin1,
                             {1: SEG1, 3: SEG3, 8: EXTRA[4]})

    def test_manifest_is_frozen_per_version(self):
        v1 = self.evidence.seal_manifest('s-main', 1)
        v3 = self.evidence.seal_manifest('s-main', 3)
        self.assertEqual(sorted(v1), [1, 2, 3])
        self.assertEqual(sorted(v3), list(range(1, 9)))
        self.assertEqual(v1[1], v3[1])
        self.assertEqual(v1[2], v3[2])
        self.assertEqual(v1[3], v3[3])


if __name__ == '__main__':
    unittest.main()
