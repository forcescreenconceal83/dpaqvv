# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Server admin commands, run where the backend runs (same environment and database settings).

    python -m app.cli reset-password EMAIL            # prompts for the new password
    echo "$NEW_PASSWORD" | python -m app.cli reset-password EMAIL --password-stdin
    docker compose exec app python -m app.cli reset-password EMAIL

Resetting signs the account out everywhere and reactivates it if it was deactivated.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from app import db
from app.security import PasswordPolicyError, hash_password, validate_password


class CommandError(Exception):
    pass


async def reset_password(email: str, password: str) -> int:
    """Set a new password for `email`. Returns how many sessions were signed out."""
    user = await db.get_user_by_email(email)
    if user is None:
        raise CommandError(f"No account with email {email!r}.")
    try:
        validate_password(password, user.email)
    except PasswordPolicyError as exc:
        raise CommandError(str(exc)) from exc
    await db.update_user(user.id, password_hash=await asyncio.to_thread(hash_password, password), is_active=True)
    revoked = await db.revoke_user_sessions(user.id)
    await db.record_auth_event("password_reset", True, user_id=user.id, email=user.email, detail="admin_cli")
    return revoked


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("New password: ")
    if getpass.getpass("Repeat it: ") != first:
        raise CommandError("The passwords didn't match.")
    return first


async def _run(args: argparse.Namespace) -> int:
    try:
        await db.init_db()
        revoked = await reset_password(args.email, _read_password(args.password_stdin))
    finally:
        await db.dispose_engines()
    print(f"Password updated for {args.email}. Signed out of {revoked} session(s).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="QuantumPatch server admin commands")
    commands = parser.add_subparsers(dest="command", required=True)
    reset = commands.add_parser("reset-password", help="set a new password for an account (no email needed)")
    reset.add_argument("email")
    reset.add_argument("--password-stdin", action="store_true", help="read the new password from standard input")
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except CommandError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
