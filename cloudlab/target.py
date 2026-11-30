"""Local command target with real synthetic file effects; no network or host file IO."""
import json
import posixpath


class TargetError(ValueError):
    pass


class TargetBook:
    def __init__(self, db, sessions):
        self.db, self.sessions = db, sessions
        sessions.targets = self
        db.executescript('''
        CREATE TABLE IF NOT EXISTS target_instances(
            uid TEXT PRIMARY KEY, epoch INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS target_entries(
            uid TEXT NOT NULL, container TEXT NOT NULL, path TEXT NOT NULL,
            kind TEXT NOT NULL, inode TEXT, destination TEXT,
            PRIMARY KEY(uid,container,path));
        CREATE TABLE IF NOT EXISTS target_inodes(
            uid TEXT NOT NULL, container TEXT NOT NULL, inode TEXT NOT NULL,
            value TEXT NOT NULL, revision INTEGER NOT NULL,
            PRIMARY KEY(uid,container,inode));
        CREATE TABLE IF NOT EXISTS target_effects(
            effect TEXT PRIMARY KEY, session TEXT NOT NULL, request TEXT NOT NULL,
            result TEXT NOT NULL);
        ''')

    @staticmethod
    def path(value):
        if not isinstance(value, str) or not value.startswith('/'):
            raise TargetError('absolute target path required')
        if '..' in value.split('/') or posixpath.normpath(value) != value or value == '/':
            raise TargetError('canonical non-root path required')
        return value

    def create(self, uid, epoch, container, files, links=None):
        if self.db.execute('SELECT 1 FROM target_instances WHERE uid=?', (uid,)).fetchone():
            raise TargetError('target instance already exists')
        with self.db:
            self.db.execute('INSERT INTO target_instances VALUES (?,?)', (uid, epoch))
            for ordinal, (path, value) in enumerate(sorted(files.items())):
                self.path(path)
                inode = 'inode-' + str(ordinal)
                self.db.execute('INSERT INTO target_entries VALUES (?,?,?,?,?,NULL)',
                                (uid, container, path, 'file', inode))
                self.db.execute('INSERT INTO target_inodes VALUES (?,?,?,?,?)',
                                (uid, container, inode, str(value), 1))
            for path, destination in (links or {}).items():
                self.path(path)
                self.path(destination)
                self.db.execute('INSERT INTO target_entries VALUES (?,?,?,?,NULL,?)',
                                (uid, container, path, 'link', destination))

    def entry(self, uid, container, path):
        path = self.path(path)
        return self.db.execute('SELECT * FROM target_entries WHERE uid=? AND container=? AND path=?',
                               (uid, container, path)).fetchone()

    def resolve(self, uid, container, path, overrides=None):
        """Resolve a name to (inode, trace); overrides simulate a pending rebind."""
        seen, trace = set(), []
        path = self.path(path)
        while path not in seen:
            seen.add(path)
            row = self.db.execute('SELECT * FROM target_entries WHERE uid=? AND container=? AND path=?',
                                  (uid, container, path)).fetchone()
            if row is None:
                raise TargetError('path absent')
            trace.append(path)
            if row['kind'] == 'file':
                return row['inode'], trace
            if overrides and path in overrides:
                path = overrides[path]
            else:
                path = row['destination']
        raise TargetError('symbolic link cycle')

    def execute(self, session_id, effect, operation, path, argument=None):
        request = json.dumps([operation, path, argument], ensure_ascii=False)
        previous = self.db.execute('SELECT * FROM target_effects WHERE effect=?', (effect,)).fetchone()
        if previous:
            if previous['session'] != session_id or previous['request'] != request:
                raise TargetError('effect identity conflict')
            return json.loads(previous['result'])
        session = self.sessions.get(session_id)
        if session.status != 'active':
            raise TargetError('session no longer active')
        row = self.db.execute('SELECT * FROM debug_sessions WHERE session_id=?', (session_id,)).fetchone()
        if self.sessions.grants.get(row['grant_id'], row['grant_version']).status != 'active':
            raise TargetError('consumed execution grant revoked')
        if operation != row['command']:
            raise TargetError('command differs from consumed permission')
        actual = self.db.execute('SELECT epoch FROM target_instances WHERE uid=?', (session.pod_uid,)).fetchone()
        if actual is None or actual['epoch'] != session.restart_epoch:
            raise TargetError('actual target epoch differs')
        if operation not in ('read', 'write', 'rebind', 'rename'):
            raise TargetError('unknown target operation')
        if operation != 'read' and not row['writable']:
            raise TargetError('read-only session cannot mutate target')
        uid, container = row['pod_uid'], row['container']
        self.path(path)
        scope = self.sessions.scope_of(session_id)
        if scope and path not in scope:
            raise TargetError('path outside declared session scope')
        with self.db:
            if operation in ('read', 'write'):
                inode, trace = self._data_target(session_id, scope, uid, container, path)
                obj = self.db.execute('SELECT * FROM target_inodes WHERE uid=? AND container=? AND inode=?',
                                      (uid, container, inode)).fetchone()
                result = dict(path=path, inode=inode, trace=trace, before=obj['value'], revision=obj['revision'])
                if operation == 'write':
                    self.db.execute('UPDATE target_inodes SET value=?,revision=revision+1 WHERE uid=? AND container=? AND inode=?',
                                    (str(argument), uid, container, inode))
                    result['after'], result['revision'] = str(argument), obj['revision'] + 1
            elif operation == 'rebind':
                result = self._rebind(uid, container, path, argument)
            else:
                result = self._rename(session_id, scope, uid, container, path, argument)
            self.db.execute('INSERT INTO target_effects VALUES (?,?,?,?)',
                            (effect, session_id, request, json.dumps(result, ensure_ascii=False)))
        return result

    def _data_target(self, session_id, scope, uid, container, path):
        """Pick the inode a read or write actually lands on for this session."""
        if not scope:
            return self.resolve(uid, container, path)
        held = self.sessions.occupancy_of(session_id)[path]
        if scope[path] == 'pin':
            return held[1], [path]
        inode, trace = self.resolve(uid, container, path)
        if inode != held[1]:
            raise TargetError('declared name no longer resolves to the held object')
        return inode, trace

    def _rebind(self, uid, container, path, argument):
        """Retarget a link, atomically transferring every affected follower.

        The decision uses the current target state: each active follow session
        whose name chain passes through this link is re-resolved against the
        pending destination. If the new chain breaks or lands on an object
        held by another session, the whole rebind is rejected and every
        mapping and occupancy stays as it was.
        """
        self.path(argument)
        old = self.entry(uid, container, path)
        if old is None or old['kind'] != 'link':
            raise TargetError('rebind requires existing symbolic link')
        transfers, planned = [], set()
        for dep in self.sessions.active_followers(uid, container):
            _, trace = self.resolve(uid, container, dep['path'])
            if path not in trace:
                continue
            try:
                inode, _ = self.resolve(uid, container, dep['path'], overrides={path: argument})
            except TargetError as exc:
                raise TargetError(f'rebind breaks declared name of session {dep["session_id"]}: {exc}') from exc
            holder = self.sessions.occupancy_holder(uid, container, 'inode', inode,
                                                    exclude=dep['session_id'])
            if holder is not None or inode in planned:
                raise TargetError(f'rebind redirects session {dep["session_id"]} into an occupied object')
            planned.add(inode)
            transfers.append((dep['session_id'], dep['path'], inode))
        self.db.execute('UPDATE target_entries SET destination=? WHERE uid=? AND container=? AND path=?',
                        (argument, uid, container, path))
        for follower, declared, inode in transfers:
            self.sessions.transfer_occupancy(follower, declared, inode)
        return dict(path=path, before=old['destination'], after=argument)

    def _rename(self, session_id, scope, uid, container, path, argument):
        """Move an entry, rejecting the move if it breaks a follower's chain."""
        self.path(argument)
        if self.entry(uid, container, argument) is not None:
            raise TargetError('rename destination occupied')
        old = self.entry(uid, container, path)
        if old is None:
            raise TargetError('rename source absent')
        for dep in self.sessions.active_followers(uid, container):
            _, trace = self.resolve(uid, container, dep['path'])
            if path in trace:
                raise TargetError(f'rename breaks declared name chain of session {dep["session_id"]}')
        self.db.execute('UPDATE target_entries SET path=? WHERE uid=? AND container=? AND path=?',
                        (argument, uid, container, path))
        if scope and path in scope:
            self.sessions.move_scoped_entry(session_id, path, argument)
        return dict(before=path, after=argument, inode=old['inode'])

    def inspect(self, uid, container):
        return [dict(r) for r in self.db.execute('''SELECT e.path,e.kind,e.destination,e.inode,i.value,i.revision
            FROM target_entries e LEFT JOIN target_inodes i USING(uid,container,inode)
            WHERE uid=? AND container=? ORDER BY e.path''', (uid, container))]
