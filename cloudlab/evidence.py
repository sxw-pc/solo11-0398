"""Ordered debug output fragments, sealing, and selective portion disclosure.

The original ``EvidenceBook.seal`` chain (payload digests → SHA-256) is kept
untouched.  On top of it we add a *blinded ordered commitment* over the whole
sealed history so that a recipient can prove that a subset of segments belongs
to one specific sealed version without receiving the rest of the text.

Design notes
------------
* At seal time every ordinal gets an independent random 256-bit nonce.  The
  leaf commitment is ``H(domain, session, version, ordinal, nonce, digest)``.
* The commitment is a Merkle tree over the ordered leaves.  A portion proof
  contains openings (digest + nonce) only for disclosed ordinals, plus the
  sibling hashes needed to recompute the root.
* Sibling hashes for withheld leaves are hashes of commitments that include a
  secret nonce, so a party that knows a *candidate* short passphrase cannot
  substitute a guessed digest and re-derive the root: the nonce is unknown.
  Undisclosed leaves' nonce/digest material is never published.
* The published root binds session id, sealed version, expected segment count
  and tree size, so swapping ordinals, mixing another session's fragment,
  changing the expected count or reusing another version's proof all fail.
"""

import hashlib
import json
import secrets
import sqlite3
from dataclasses import dataclass

from .sessions import SessionBook, SessionError  # noqa: F401  (re-exported)


class EvidenceError(ValueError):
    pass


LEAF_DOMAIN = b'cloudlab/seal-leaf/v1\x00'
NODE_DOMAIN = b'cloudlab/seal-node/v1\x00'
ROOT_DOMAIN = b'cloudlab/seal-root/v1\x00'
EMPTY_TREE_DOMAIN = b'cloudlab/seal-empty/v1\x00'
PROOF_KIND = 'blinded-seal-portion'


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':')).encode('utf-8')


def _digest_text(payload: str) -> str:
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def _leaf_hash(session_id: str, seal_version: int, ordinal: int,
               nonce: str, payload_digest: str) -> str:
    return hashlib.sha256(LEAF_DOMAIN + _canonical(
        ['leaf', session_id, seal_version, ordinal, nonce, payload_digest])).hexdigest()


def _node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(NODE_DOMAIN + bytes.fromhex(left_hex)
                          + bytes.fromhex(right_hex)).hexdigest()


def _levels(leaf_hashes: list[str]) -> list[list[str]]:
    """Ordered Merkle levels; an unpaired node is promoted unchanged."""
    levels = [list(leaf_hashes)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        nxt = []
        for i in range(0, len(current), 2):
            if i + 1 < len(current):
                nxt.append(_node_hash(current[i], current[i + 1]))
            else:
                nxt.append(current[i])
        levels.append(nxt)
    return levels


def _merkle_root(leaf_hashes: list[str]) -> str:
    if not leaf_hashes:
        return hashlib.sha256(EMPTY_TREE_DOMAIN).hexdigest()
    return _levels(leaf_hashes)[-1][0]


def _audit_path(levels: list[list[str]], index: int) -> list[dict]:
    path = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            side = 'left' if sibling < index else 'right'
            path.append({'side': side, 'hash': level[sibling]})
        else:
            # Promoted node: nothing is hashed at this step.
            path.append({'side': 'promote', 'hash': None})
        index //= 2
    return path


def _root_from_path(leaf_hex: str, path: list[dict]) -> str:
    node = leaf_hex
    for step in path:
        side = step['side']
        if side == 'promote':
            continue
        if side == 'left':
            node = _node_hash(step['hash'], node)
        elif side == 'right':
            node = _node_hash(node, step['hash'])
        else:
            raise EvidenceError('malformed audit path')
    return node


def _published_root(session_id: str, seal_version: int, expected_segments: int,
                    tree_size: int, seal_status: str, merkle_root: str) -> str:
    return hashlib.sha256(ROOT_DOMAIN + _canonical(
        ['seal', session_id, seal_version, expected_segments,
         tree_size, seal_status, merkle_root])).hexdigest()


# ----------------------------------------------------------------------
# Fully offline public verifier (no SQLite, no server state)
# ----------------------------------------------------------------------

def verify_published(proof: dict, session_id: str, ordinals,
                     expected_published_root: str,
                     payloads: dict[int, str] | None = None) -> dict:
    """Check a portion proof independently of the database.

    ``expected_published_root`` is the seal fingerprint obtained out of band
    from the responsible party (see EvidenceBook.seal_attestation).  It is
    mandatory: without a pinned identity any fabricated-yet-consistent proof
    would pass.  No SQLite connection and no undisclosed payload is used.
    """
    if not expected_published_root:
        raise EvidenceError('a pinned seal fingerprint is required')
    ordinals = tuple(ordinals)
    if not ordinals or len(set(ordinals)) != len(ordinals):
        raise EvidenceError('ordinals must be distinct and non-empty')
    if any(not isinstance(o, int) or o < 1 for o in ordinals):
        raise EvidenceError('ordinals must be positive integers')
    if proof.get('kind') != PROOF_KIND:
        raise EvidenceError('not a sealed portion proof')
    if proof.get('session_id') != session_id:
        raise EvidenceError('proof belongs to another session')
    version = proof.get('seal_version')
    expected = proof.get('expected_segments')
    tree_size = proof.get('tree_size')
    seal_status = proof.get('seal_status')
    if not isinstance(version, int) or version < 1:
        raise EvidenceError('proof has no sealed version')
    if not isinstance(expected, int) or expected < 1:
        raise EvidenceError('proof has no expected segment count')
    if not isinstance(tree_size, int) or tree_size != expected:
        raise EvidenceError('sealed version is not a complete history')
    if seal_status not in ('sealed', 'violating'):
        raise EvidenceError('proof claims an unattested seal status')
    leaves = proof.get('leaves')
    if not isinstance(leaves, list) or [leaf.get('ordinal') for leaf in leaves] != list(ordinals):
        raise EvidenceError('proof leaves do not match requested positions')
    if any(o > expected for o in ordinals):
        raise EvidenceError('ordinal outside expected segment count')
    depth = (expected - 1).bit_length()
    for leaf in leaves:
        for field in ('ordinal', 'payload_digest', 'blind', 'path'):
            if field not in leaf:
                raise EvidenceError('incomplete leaf opening')
        if len(leaf['path']) != depth:
            raise EvidenceError('audit path length does not match the sealed tree')
        if _leaf_hash(session_id, version, leaf['ordinal'], leaf['blind'],
                      leaf['payload_digest']) != leaf.get('leaf_hash'):
            raise EvidenceError('leaf commitment does not match opening')
        if _root_from_path(leaf['leaf_hash'], leaf['path']) != proof.get('merkle_root'):
            raise EvidenceError('audit path does not reach the sealed root')
        if payloads is not None:
            if leaf['ordinal'] not in payloads:
                raise EvidenceError('missing disclosed payload')
            if _digest_text(payloads[leaf['ordinal']]) != leaf['payload_digest']:
                raise EvidenceError('disclosed payload does not open its commitment')
    derived = _published_root(session_id, version, expected, tree_size,
                              seal_status, proof['merkle_root'])
    if derived != proof.get('published_root'):
        raise EvidenceError('published root does not bind session, version and count')
    if derived != expected_published_root:
        raise EvidenceError('proof does not match the pinned seal fingerprint')
    return {'session_id': session_id, 'seal_version': version,
            'expected_segments': expected, 'seal_status': seal_status,
            'ordinals': list(ordinals), 'published_root': derived}


# ----------------------------------------------------------------------
# Seal-time commitment builder (used from EvidenceBook and the export path)
# ----------------------------------------------------------------------

def _attestation_row(book, session_id: str, seal_version: int):
    row = book.db.execute('SELECT * FROM seal_attestations WHERE session_id=? AND seal_version=?',
                          (session_id, seal_version)).fetchone()
    if not row:
        raise EvidenceError('sealed version has no portion attestation')
    return row


def _volume_rows(book, session_id: str, seal_version: int):
    return book.db.execute('''SELECT ordinal,nonce,payload_digest,leaf_hash
        FROM seal_volume WHERE session_id=? AND seal_version=? ORDER BY ordinal''',
        (session_id, seal_version)).fetchall()


def build_portion_proof(book, session_id: str, seal_version: int, ordinals,
                        payloads: dict[int, str] | None = None) -> dict:
    """Construct a proof for exactly ``ordinals`` of one attested seal."""
    ordinals = tuple(ordinals)
    if not ordinals or len(set(ordinals)) != len(ordinals):
        raise EvidenceError('ordinals must be distinct and non-empty')
    attestation = _attestation_row(book, session_id, seal_version)
    if attestation['status'] != 'sealed':
        raise EvidenceError('sealed version is not a complete history')
    if attestation['tree_size'] != attestation['expected_segments']:
        raise EvidenceError('sealed version is not a complete history')
    rows = _volume_rows(book, session_id, seal_version)
    leaves_by_ordinal = {row['ordinal']: row for row in rows}
    if set(leaves_by_ordinal) != set(range(1, attestation['expected_segments'] + 1)):
        raise EvidenceError('sealed version has gaps; cannot attest a complete history')
    if not set(ordinals) <= set(leaves_by_ordinal):
        raise EvidenceError('ordinal not present in sealed version')
    levels = _levels([leaves_by_ordinal[o]['leaf_hash']
                      for o in sorted(leaves_by_ordinal)])
    order = sorted(leaves_by_ordinal)
    proof_leaves = []
    for ordinal in ordinals:
        row = leaves_by_ordinal[ordinal]
        if payloads is not None:
            if ordinal not in payloads or _digest_text(payloads[ordinal]) != row['payload_digest']:
                raise EvidenceError('disclosed payload does not match sealed ordinal')
        index = order.index(ordinal)
        proof_leaves.append({'ordinal': ordinal,
                             'payload_digest': row['payload_digest'],
                             'blind': row['nonce'],
                             'leaf_hash': row['leaf_hash'],
                             'path': _audit_path(levels, index)})
    return {'kind': PROOF_KIND, 'session_id': session_id,
            'seal_version': seal_version,
            'expected_segments': attestation['expected_segments'],
            'tree_size': attestation['tree_size'],
            'seal_status': attestation['status'],
            'merkle_root': attestation['merkle_root'],
            'published_root': attestation['published_root'],
            'leaves': proof_leaves}


def audit_export(book, grants, permit_id: str, recipient: str, session_id: str,
                 seal_version: int, audience: str, now: int) -> dict:
    """Audience-aware package served behind a read permit.

    ``internal`` returns the full original and a recomputation of the original
    seal digest.  ``external`` returns only the permitted ordinals plus an
    offline portion proof; the undisclosed text never enters the package.  The
    caller cannot pick a broader audience than the permit was issued for.
    """
    from .authorization import ReadPermitError

    permit = grants.read_permit(permit_id, now)
    if permit.status != 'active':
        raise ReadPermitError('read permit is no longer active')
    if permit.recipient != recipient:
        raise ReadPermitError('read permit belongs to another recipient')
    if permit.session_id != session_id or permit.seal_version != seal_version:
        raise ReadPermitError('read permit does not cover this session or sealed version')
    if audience != permit.audience:
        raise ReadPermitError('requested audience exceeds the read permit')

    seal = book.db.execute('SELECT * FROM evidence_seals WHERE session_id=? AND seal_version=?',
                           (session_id, seal_version)).fetchone()
    if not seal:
        raise EvidenceError('no sealed version for session')
    # Attestation existence also enforces "no complete history from a gap".
    attestation = _attestation_row(book, session_id, seal_version)
    if attestation['tree_size'] != seal['expected_segments']:
        raise EvidenceError('sealed version is not a complete history')

    if audience == 'internal':
        # An internal restricted-audit contract covers the complete original
        # of this sealed version; anything narrower is not a full-original
        # mandate and must use the external portion path instead.
        if tuple(range(1, seal['expected_segments'] + 1)) != permit.ordinals:
            raise ReadPermitError('internal permit must cover the complete sealed history')
        # "Full original" means the original document of *this* sealed version,
        # so later appends to the same session do not change it.
        rows = book.db.execute('''SELECT s.ordinal,s.payload FROM output_segments s
            JOIN seal_manifests m ON m.session_id=s.session_id
                 AND m.ordinal=s.ordinal AND m.payload_digest=s.payload_digest
            WHERE s.session_id=? AND m.seal_version=? ORDER BY s.ordinal''',
            (session_id, seal_version)).fetchall()
        if [row['ordinal'] for row in rows] != list(range(1, seal['expected_segments'] + 1)):
            raise EvidenceError('stored original no longer matches sealed manifest')
        segments = [{'ordinal': row['ordinal'], 'payload': row['payload']} for row in rows]
        recomputed = hashlib.sha256(
            ''.join(_digest_text(item['payload']) for item in segments).encode()).hexdigest()
        return {'session_id': session_id, 'seal_version': seal_version,
                'audience': 'internal', 'recipient': recipient,
                'full_original': True, 'segments': segments,
                'original_content_digest': seal['content_digest'],
                'recomputed_content_digest': recomputed,
                'matches_original': recomputed == seal['content_digest'],
                'published_root': attestation['published_root']}

    # External: emit exactly the permit's ordinals, nothing more.
    requested = tuple(sorted(set(permit.ordinals)))
    placeholders = ','.join('?' for _ in requested)
    rows = book.db.execute(
        f'SELECT ordinal,payload FROM output_segments WHERE session_id=? '
        f'AND ordinal IN ({placeholders}) ORDER BY ordinal',
        (session_id, *requested)).fetchall()
    available = {row['ordinal']: row['payload'] for row in rows}
    if set(available) != set(requested):
        raise ReadPermitError('permit ordinal absent from evidence stream')
    segments = [{'ordinal': o, 'payload': available[o]} for o in requested]
    proof = build_portion_proof(book, session_id, seal_version, requested,
                                {o: available[o] for o in requested})
    return {'session_id': session_id, 'seal_version': seal_version,
            'audience': 'external', 'recipient': recipient,
            'full_original': False, 'segments': segments,
            'proof': proof}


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
        CREATE TABLE IF NOT EXISTS seal_manifests (
            session_id TEXT NOT NULL, seal_version INTEGER NOT NULL,
            ordinal INTEGER NOT NULL, payload_digest TEXT NOT NULL,
            PRIMARY KEY(session_id,seal_version,ordinal));
        CREATE TABLE IF NOT EXISTS seal_volume (
            session_id TEXT NOT NULL, seal_version INTEGER NOT NULL,
            ordinal INTEGER NOT NULL, nonce TEXT NOT NULL,
            payload_digest TEXT NOT NULL, leaf_hash TEXT NOT NULL,
            PRIMARY KEY(session_id,seal_version,ordinal));
        CREATE TABLE IF NOT EXISTS seal_attestations (
            session_id TEXT NOT NULL, seal_version INTEGER NOT NULL,
            expected_segments INTEGER NOT NULL, tree_size INTEGER NOT NULL,
            status TEXT NOT NULL, merkle_root TEXT NOT NULL,
            published_root TEXT NOT NULL,
            PRIMARY KEY(session_id,seal_version));
        CREATE TABLE IF NOT EXISTS audit_violations (
            session_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
            grant_id TEXT NOT NULL, revoked_at INTEGER NOT NULL,
            observed_at INTEGER NOT NULL, reason TEXT NOT NULL,
            PRIMARY KEY(session_id,ordinal));
        """)

    def append(self, session_id: str, ordinal: int, at_time: int, payload: str) -> str:
        session = self.sessions.get(session_id)
        if ordinal < 1:
            raise EvidenceError('segment ordinal must start at one')
        if at_time < session.started_at:
            raise EvidenceError('segment predates session')
        content_hash = _digest_text(payload)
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
                WHERE s.session_id=? AND r.revoked_at<=?''', (session_id, at_time)).fetchone()
            if revoke:
                self.db.execute('INSERT INTO audit_violations VALUES (?,?,?,?,?,?)',
                                (session_id, ordinal, revoke['grant_id'], revoke['revoked_at'],
                                 at_time, 'execution evidence arrived after grant revocation'))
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
        seal_version = latest + 1
        complete = not missing and not extra
        with self.db:
            self.db.execute('INSERT INTO evidence_seals VALUES (?,?,?,?,?,?,?)',
                            (session_id, seal_version, status, expected_segments,
                             str(missing), digest, reason))
            # Freeze the version→ordinal relation at seal time.  Later appends
            # cannot rewrite what this version attested to.
            if not extra:
                for row in rows:
                    self.db.execute('INSERT INTO seal_manifests VALUES (?,?,?,?)',
                                    (session_id, seal_version, row['ordinal'], row['payload_digest']))
            if complete:
                self._attest(session_id, seal_version, status, rows)
        return SealDecision(session_id, status, len(rows), missing, digest, reason)

    def _attest(self, session_id: str, seal_version: int, status: str, rows) -> None:
        nonces, leaf_hashes = {}, []
        for row in rows:
            nonce = secrets.token_hex(32)
            leaf = _leaf_hash(session_id, seal_version, row['ordinal'],
                              nonce, row['payload_digest'])
            nonces[row['ordinal']] = (nonce, leaf)
            leaf_hashes.append(leaf)
            self.db.execute('INSERT INTO seal_volume VALUES (?,?,?,?,?,?)',
                            (session_id, seal_version, row['ordinal'], nonce,
                             row['payload_digest'], leaf))
        root = _merkle_root(leaf_hashes)
        published = _published_root(session_id, seal_version, len(rows), len(rows),
                                    status, root)
        self.db.execute('INSERT INTO seal_attestations VALUES (?,?,?,?,?,?,?)',
                        (session_id, seal_version, len(rows), len(rows), status,
                         root, published))

    def seal_manifest(self, session_id: str, seal_version: int) -> dict[int, str]:
        rows = self.db.execute('''SELECT ordinal,payload_digest FROM seal_manifests
            WHERE session_id=? AND seal_version=? ORDER BY ordinal''',
            (session_id, seal_version)).fetchall()
        if not rows:
            raise EvidenceError('no manifest for sealed version')
        return {row['ordinal']: row['payload_digest'] for row in rows}

    def seal_attestation(self, session_id: str, seal_version: int) -> dict:
        """Pinnable fingerprint of one sealed version (out-of-band channel)."""
        row = _attestation_row(self, session_id, seal_version)
        return {'session_id': row['session_id'], 'seal_version': row['seal_version'],
                'expected_segments': row['expected_segments'],
                'status': row['status'], 'published_root': row['published_root']}

    def build_portion_proof(self, session_id: str, seal_version: int, ordinals,
                            payloads: dict[int, str] | None = None) -> dict:
        return build_portion_proof(self, session_id, seal_version, ordinals, payloads)

    def verify_pair(self, session_id: str, seal_version: int, ordinals,
                    payloads: dict[int, str] | None = None,
                    expected_published_root: str | None = None) -> dict:
        """Check a portion against the recorded seal without trusting the caller.

        The pinned fingerprint defaults to the one recorded at seal time.
        """
        if expected_published_root is None:
            expected_published_root = _attestation_row(self, session_id, seal_version)['published_root']
        proof = build_portion_proof(self, session_id, seal_version, ordinals, payloads)
        return verify_published(proof, session_id, ordinals,
                                expected_published_root, payloads)

    def audit_export(self, grants, permit_id: str, recipient: str, session_id: str,
                     seal_version: int, audience: str, now: int) -> dict:
        """Package exactly what the read permit allows for the given audience."""
        return audit_export(self, grants, permit_id, recipient, session_id,
                            seal_version, audience, now)

    def deliver_local(self, grants, permit_id: str, recipient: str, session_id: str,
                      seal_version: int, ordinals, now: int) -> dict:
        """Server-side disclosure boundary: only the permitted package leaves.

        This package entry never materialises the rest of the stream for the
        caller to filter.  Audience is taken from the permit, not from the
        caller: an external permit always yields a portion package even if the
        caller asks for everything.
        """
        from .authorization import ReadPermitError

        permit = grants.require_read(permit_id, recipient, session_id,
                                     seal_version, ordinals, now)
        if permit.audience == 'internal':
            # Internal supervisors contracted for the original document.
            return audit_export(self, grants, permit_id, recipient, session_id,
                                seal_version, 'internal', now)
        requested = tuple(sorted(set(ordinals)))
        attestation = _attestation_row(self, session_id, seal_version)
        if attestation['tree_size'] != attestation['expected_segments']:
            raise EvidenceError('sealed version is not a complete history')
        rows = _volume_rows(self, session_id, seal_version)
        digests = {row['ordinal']: row['payload_digest'] for row in rows}
        if not set(requested) <= set(digests):
            raise ReadPermitError('requested ordinal is not part of the sealed version')
        # Select only the permitted rows: the server never materialises the
        # rest of the stream for a caller to filter client-side.
        placeholders = ','.join('?' for _ in requested)
        stored = self.db.execute(
            f'SELECT ordinal,payload FROM output_segments WHERE session_id=? '
            f'AND ordinal IN ({placeholders}) ORDER BY ordinal',
            (session_id, *requested)).fetchall()
        available = {row['ordinal']: row['payload'] for row in stored}
        if set(available) != set(requested):
            raise ReadPermitError('requested ordinal is not part of the evidence stream')
        if any(_digest_text(available[o]) != digests[o] for o in requested):
            raise EvidenceError('stored payload no longer matches sealed manifest')
        segments = [{'ordinal': o, 'payload': available[o]} for o in requested]
        proof = build_portion_proof(self, session_id, seal_version, requested,
                                    {o: available[o] for o in requested})
        return {'session_id': session_id, 'seal_version': seal_version,
                'recipient': recipient, 'audience': permit.audience,
                'full_original': False, 'segments': segments, 'proof': proof}

    def verify(self, session_id: str) -> SealDecision:
        last = self.db.execute('SELECT * FROM evidence_seals WHERE session_id=? ORDER BY seal_version DESC LIMIT 1',
                               (session_id,)).fetchone()
        if not last:
            raise EvidenceError('session has no seal')
        rows = self.db.execute('SELECT * FROM output_segments WHERE session_id=? ORDER BY ordinal',
                               (session_id,)).fetchall()
        actual = {row['ordinal'] for row in rows}
        expected = set(range(1, last['expected_segments'] + 1))
        missing = tuple(sorted(expected - actual))
        extra = actual - expected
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
        if status != last['status'] or digest != last['content_digest']:
            raise EvidenceError('sealed evidence changed; prior conclusion is stale')
        return SealDecision(session_id, status, len(rows), missing, digest, reason)
