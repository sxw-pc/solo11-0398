"""Pure rectangle-cover planner for one-session debug bundle contracts.

Given a contract of required command/container pairs (M) and explicitly
allowed but not required extra pairs (E), enumerate every non-dominated way
to cover M with rectangular credentials whose union stays inside M ∪ E.

Plans are scored by (actual credential count, distinct extra pairs opened in
the union of all credentials).  An extra pair covered by two credentials is
counted once, never per credential.  The planner is pure: it consumes no
permission and touches no database; issuance re-verifies the policy later.
"""


def _pairs(pairs):
    return sorted({(str(command), str(container)) for command, container in pairs})


def _rectangles(commands, containers, allowed, required):
    """Every non-empty commands-subset x containers-subset rectangle that stays
    inside ``allowed`` and covers at least one required pair.  Rectangles that
    open only extra pairs are useless and therefore excluded."""
    rects = []
    for cmask in range(1, 1 << len(commands)):
        cmds = tuple(command for i, command in enumerate(commands) if cmask & (1 << i))
        for kmask in range(1, 1 << len(containers)):
            ctrs = tuple(container for i, container in enumerate(containers) if kmask & (1 << i))
            cells = {(command, container) for command in cmds for container in ctrs}
            if cells <= allowed and cells & required:
                rects.append((cmds, ctrs, cells))
    return rects


def _prune(entries):
    """Keep the Pareto-minimal (extras, plan) entries of one DP bucket.

    All entries in a bucket spend the same number of credentials, so an entry
    is dominated exactly when another entry's extra set is a strict subset.
    Ties on the extra set keep the lexicographically smallest plan for
    determinism."""
    best = {}
    for extras, plan in entries:
        if extras not in best or plan < best[extras]:
            best[extras] = plan
    return [(extras, plan) for extras, plan in best.items()
            if not any(other < extras for other in best)]


def plan_frontier(commands, containers, required, extra):
    """Return the non-dominated issuance plans for one bundle contract.

    ``required`` (M) must be covered by the union of credential ranges;
    ``extra`` (E) may be opened but is never required.  Both must live inside
    the commands x containers grid and together cover at most nine pairs.

    Each returned plan carries the actual range list, not just a score:
    ``credentials`` is the sorted list of rectangular ranges, and
    ``extra_pairs`` is the deduplicated union of extra pairs those ranges
    open.  Plans are sorted by (credential count, extra pair count).
    """
    commands = sorted({str(command) for command in commands})
    containers = sorted({str(container) for container in containers})
    required = _pairs(required)
    extra = _pairs(extra)
    if not required:
        raise ValueError('required combinations must be nonempty')
    required_set = set(required)
    extra_set = set(extra)
    if required_set & extra_set:
        raise ValueError('required and extra combinations overlap')
    grid = {(command, container) for command in commands for container in containers}
    if not required_set <= grid or not extra_set <= grid:
        raise ValueError('contract combinations outside command/container grid')
    if len(required_set | extra_set) > 9:
        raise ValueError('a bundle contract covers at most nine combinations')
    index = {pair: i for i, pair in enumerate(required)}
    full = (1 << len(required)) - 1
    rects = []
    for cmds, ctrs, cells in _rectangles(commands, containers,
                                         required_set | extra_set, required_set):
        mask = 0
        for cell in cells & required_set:
            mask |= 1 << index[cell]
        rects.append((cmds, ctrs, mask, frozenset(cells & extra_set)))
    # Exact joint cover search: layer k holds the Pareto-optimal plans that
    # use exactly k credentials, indexed by the covered required-pair set.
    layers = [{0: [(frozenset(), ())]}]
    for _depth in range(1, len(required) + 1):
        current = {}
        for state, entries in layers[-1].items():
            for extras, plan in entries:
                for cmds, ctrs, mask, cells in rects:
                    nstate = state | mask
                    nplan = tuple(sorted(plan + ((cmds, ctrs),)))
                    current.setdefault(nstate, []).append((extras | cells, nplan))
        layers.append({state: _prune(entries) for state, entries in current.items()})
    best = {}
    for depth, layer in enumerate(layers):
        if depth == 0:
            continue
        for extras, plan in layer.get(full, []):
            key = (depth, len(extras))
            if key not in best or plan < best[key][0]:
                best[key] = (plan, extras)
    frontier = []
    lowest = None
    for count, extra_count in sorted(best):
        if lowest is None or extra_count < lowest:
            lowest = extra_count
            frontier.append((count, extra_count))
    plans = []
    for count, extra_count in frontier:
        plan, extras = best[(count, extra_count)]
        plans.append(dict(
            credential_count=count,
            extra_count=extra_count,
            extra_pairs=sorted(extras),
            credentials=[dict(commands=list(cmds), containers=list(ctrs))
                         for cmds, ctrs in plan]))
    return plans
