"""Public commands for grant, session and evidence subsystems."""

import argparse
import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .authorization import GrantBook, AuthorizationError
from .sessions import SessionBook, SessionError
from .evidence import EvidenceBook, EvidenceError
from .workflow import run_workflow


def _books(db_path):
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    grants = GrantBook(db)
    sessions = SessionBook(db, grants)
    evidence = EvidenceBook(db, sessions)
    return db, grants, sessions, evidence


def run(command: str, db_path: str, fixture: dict) -> dict:
    if command == 'debug-evidence':
        return run_workflow(db_path, fixture)
    db, grants, sessions, evidence = _books(db_path)
    try:
        try:
            grant = grants.issue(fixture['grant'], fixture['policy'], fixture['now'])
            if command == 'debug-grant':
                return {'outcome': grant.status, 'grant': asdict(grant)}
            if grant.status != 'active':
                return {'outcome': 'denied', 'reason': grant.reason, 'grant': asdict(grant)}
            session = sessions.start(fixture['session'], fixture['pod'], fixture['now'] + 1)
            return {'outcome': session.status, 'session': asdict(session),
                    'grant': asdict(grant)}
        except (AuthorizationError, SessionError, EvidenceError) as exc:
            return {'outcome': 'denied', 'reason': str(exc)}
    finally:
        db.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline Pod debug decision system')
    parser.add_argument('command', choices=['demo', 'debug-grant', 'debug-session', 'debug-evidence'])
    parser.add_argument('--db', default='demo.sqlite')
    parser.add_argument('--fixture')
    args = parser.parse_args(argv)
    fixture_path = args.fixture or str(Path(__file__).resolve().parent.parent / 'examples' / 'debug-workflow.json')
    with open(fixture_path, encoding='utf-8') as handle:
        fixture = json.load(handle)
    command = 'debug-evidence' if args.command == 'demo' else args.command
    print(json.dumps(run(command, args.db, fixture), ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
