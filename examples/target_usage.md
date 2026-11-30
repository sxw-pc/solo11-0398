# Local synthetic target

`cloudlab.target.TargetBook` adds target file effects to the existing grant and
session books. It operates only on the supplied SQLite connection. It does not
open host files, run processes or contact Kubernetes.

Create a target with `create(uid, epoch, container, files, links)`. Issue a grant
for `read`, `write`, `rebind` or `rename`, then start a session through the existing
`SessionBook.start`. `execute(session_id, effect, operation, path, argument)` uses
that consumed command permission. `inspect(uid, container)` observes actual file
values and revisions. An existing effect identity retrieves its original receipt;
reusing it with a different request is rejected.

Paths are canonical absolute target names. Symbolic links reference names, and
renaming a file preserves its inode without rewriting symbolic-link destinations.
New effects are rejected after session closure, grant revocation or target epoch
replacement.

A writable session started without a scope keeps the historical container-wide
writer exclusion. A writable session may instead pass `scope={path: contract}`
to `SessionBook.start`, a self-narrowing of its consumed command and container
permission: `read`/`write` sessions occupy the inode each declared path
currently resolves to ('follow' stays bound to the logical name, 'pin' stays
bound to that physical inode), while `rebind`/`rename` sessions pin the
declared entry itself. Scoped sessions holding disjoint objects are admitted
concurrently. A rebind or rename is decided against the current target state:
if it would break a follower's name chain or redirect it onto an object held
by another session, the change is rejected atomically; otherwise affected
followers' occupancy transfers with the change. A pin session is unaffected by
name changes and keeps writing its original inode.
