"""Local LifeGuard administration. Run on the Mac only; there is no network surface.

python -m lifeguard --db PATH enroll-code --user USER [--ttl-minutes N]
python -m lifeguard --db PATH credentials [--user USER] [--all]
python -m lifeguard --db PATH revoke CREDENTIAL_ID
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from lifeguard.approvals.credentials import ENROLLMENT_CODE_TTL, CredentialStore


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m lifeguard", description=__doc__.splitlines()[0]
    )
    parser.add_argument("--db", required=True, help="path to the LifeGuard SQLite database")
    sub = parser.add_subparsers(dest="command", required=True)

    enroll = sub.add_parser("enroll-code", help="issue a single-use passkey enrolment code")
    enroll.add_argument("--user", required=True)
    enroll.add_argument(
        "--ttl-minutes",
        type=int,
        default=int(ENROLLMENT_CODE_TTL.total_seconds() // 60),
        help="minutes until the code expires (max 60)",
    )

    listing = sub.add_parser("credentials", help="list enrolled passkeys")
    listing.add_argument("--user")
    listing.add_argument("--all", action="store_true", help="include revoked passkeys")

    revoke = sub.add_parser("revoke", help="revoke a passkey so it can no longer approve")
    revoke.add_argument("credential_id")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    store = CredentialStore(args.db)
    store.init()
    try:
        if args.command == "enroll-code":
            ttl = timedelta(minutes=args.ttl_minutes)
            code = store.issue_enrollment_code(args.user, ttl=ttl)
            print(f"Enrolment code for {args.user}: {code}")
            print(f"Single use, expires in {args.ttl_minutes} minutes. Enter it on the device.")
        elif args.command == "credentials":
            for c in store.list_credentials(args.user, include_revoked=args.all):
                state = "revoked" if c.revoked_at else "active"
                synced = "synced" if c.backed_up else "device-bound"
                created = c.created_at.strftime("%Y-%m-%d %H:%M")
                print(f"{c.id}  {c.user_id}  {c.label!r}  {synced}  {state}  {created} UTC")
        elif args.command == "revoke":
            store.revoke(args.credential_id)
            print(f"Revoked {args.credential_id}")
    except (ValueError, LookupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
