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
The existing container-wide writer exclusion remains in force. New effects are
rejected after session closure, grant revocation or target epoch replacement.
