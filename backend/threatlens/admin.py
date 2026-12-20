"""Account administration from the command line (run from backend/).

    python -m threatlens.admin create-user alice --role owner     # prompts for the password
    python -m threatlens.admin list-users

The password is read from the THREATLENS_NEW_PASSWORD environment variable or a hidden prompt, never from an
argument (arguments end up in shell history and process lists).
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from .auth import Accounts
from .config import settings
from .db import Database, database_url, migrate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m threatlens.admin")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-user", help="create an owner (customer) or admin account")
    create.add_argument("username")
    create.add_argument("--role", choices=["owner", "admin"], default="owner")
    sub.add_parser("list-users", help="list accounts")
    args = parser.parse_args(argv)

    db = Database(database_url(settings), settings.db_pool_max)
    try:
        migrate(db)
        accounts = Accounts(db)
        if args.command == "list-users":
            for u in accounts.list():
                print(f"{u.username:24} {u.role:6} {'disabled' if u.disabled else ''}")
            return 0
        password = os.getenv("THREATLENS_NEW_PASSWORD") or getpass.getpass("Password (12+ characters): ")
        try:
            user = accounts.create_user(args.username, password, args.role)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"Created {user.role} {user.username!r}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
