"""Public end to end debug workflow joining grant, session, and evidence books."""

import json
import sqlite3
from .authorization import GrantBook
from .sessions import SessionBook
from .evidence import EvidenceBook


def run_workflow(db_path: str, scenario: dict) -> dict:
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    grants = GrantBook(db)
    sessions = SessionBook(db, grants)
    evidence = EvidenceBook(db, sessions)
    trace = []
    try:
        grant = grants.issue(scenario['grant'], scenario['policy'], scenario['now'])
        trace.append({'stage': 'grant', 'status': grant.status, 'reason': grant.reason})
        if grant.status != 'active':
            return {'outcome': 'denied', 'trace': trace}
        session = sessions.start(scenario['session'], scenario['pod'], scenario['now'] + 1)
        trace.append({'stage': 'session', 'status': session.status,
                      'pod_uid': session.pod_uid, 'restart_epoch': session.restart_epoch})
        for item in scenario.get('segments', []):
            digest = evidence.append(session.session_id, item['ordinal'], item['at_time'], item['payload'])
            trace.append({'stage': 'segment', 'ordinal': item['ordinal'], 'digest': digest})
        if scenario.get('revoke'):
            revocation = scenario['revoke']
            grants.revoke(grant.grant_id, grant.version, revocation['at_time'], revocation['reason'])
            closed = sessions.close_revoked(grant.grant_id, grant.version, revocation['at_time'])
            trace.append({'stage': 'revoke', 'closed_sessions': closed})
        for item in scenario.get('late_segments', []):
            evidence.append(session.session_id, item['ordinal'], item['at_time'], item['payload'])
            trace.append({'stage': 'late_segment', 'ordinal': item['ordinal']})
        seal = evidence.seal(session.session_id, scenario['expected_segments'])
        trace.append({'stage': 'seal', 'status': seal.status,
                      'missing': seal.missing, 'digest': seal.content_digest})
        return {'outcome': seal.status, 'trace': trace}
    finally:
        db.close()


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Run an offline Pod debug evidence scenario')
    parser.add_argument('--db', required=True)
    parser.add_argument('--fixture', required=True)
    args = parser.parse_args(argv)
    with open(args.fixture, encoding='utf-8') as handle:
        scenario = json.load(handle)
    print(json.dumps(run_workflow(args.db, scenario), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
