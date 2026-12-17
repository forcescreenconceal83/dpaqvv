# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Auth core: password hashing & rules, tokens, users, memberships, sessions, security log.

Runs on SQLite and (with TEST_DATABASE_URL) PostgreSQL.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError

from app import db
from app.db.session import _get_sessionmaker
from app.models import SessionRow
from app.security import (
    InvalidEmailError,
    PasswordPolicyError,
    hash_password,
    hash_token,
    needs_rehash,
    new_token,
    normalize_email,
    utcnow,
    validate_password,
    verify_password,
)

GOOD_PASSWORD = "correct horse battery staple"


# --------------------------------------------------------------------------- passwords


def test_password_hash_is_argon2id_salted_and_verifies() -> None:
    h1, h2 = hash_password(GOOD_PASSWORD), hash_password(GOOD_PASSWORD)
    assert h1.startswith("$argon2id$")
    assert h1 != h2, "each hash must use a fresh random salt"
    assert verify_password(h1, GOOD_PASSWORD)
    assert not verify_password(h1, GOOD_PASSWORD + "!")
    assert not verify_password(None, GOOD_PASSWORD)  # account without a password
    assert not verify_password("not-a-hash", GOOD_PASSWORD)
    assert not needs_rehash(h1)
    assert verify_password(hash_password("pässwörd ünïcödé ✓ long enough"), "pässwörd ünïcödé ✓ long enough")


@pytest.mark.parametrize(
    "password, problem",
    [
        ("short", "at least 12"),
        ("x" * 257, "at most 256"),
        ("password1234", "too easy"),
        ("aaaaaaaaaaaaaaaa", "too easy"),
        ("ababababababab", "too easy"),
        ("alice.smith-is-great", "email"),
    ],
)
def test_password_rules_reject(password: str, problem: str) -> None:
    with pytest.raises(PasswordPolicyError, match=problem):
        validate_password(password, email="alice.smith@example.com")


def test_password_rules_accept_passphrases() -> None:
    validate_password(GOOD_PASSWORD, email="alice@example.com")
    validate_password("Tr0ub4dor&3-but-longer", email="bob@example.com")


# --------------------------------------------------------------------------- tokens & emails


def test_tokens_are_random_and_only_hashes_are_comparable() -> None:
    tokens = {new_token() for _ in range(100)}
    assert len(tokens) == 100
    token = next(iter(tokens))
    assert len(token) >= 43
    assert hash_token(token) == hash_token(token) and len(hash_token(token)) == 64
    assert hash_token(token) != token


def test_normalize_email() -> None:
    assert normalize_email("  Alice@Example.COM ") == "alice@example.com"
    for bad in ["", "alice", "alice@", "@example.com", "a b@example.com", "alice@localhost"]:
        with pytest.raises(InvalidEmailError):
            normalize_email(bad)


@pytest.mark.parametrize("good", ["a@b.co", "a+tag@mail.example.com", "a@b..c", "x" * 314 + "@b.com"])
def test_email_shape_accepted(good: str) -> None:
    assert normalize_email(good) == good


@pytest.mark.parametrize(
    "bad", ["@b.co", "a@", "a@b", "a@.co", "a@b.", "a@@b.co", "a@b.co@c.de", "a b@c.de", "a@b\t.co", "x" * 315 + "@b.com"]
)
def test_email_shape_refused(bad: str) -> None:
    with pytest.raises(InvalidEmailError):
        normalize_email(bad)


# --------------------------------------------------------------------------- users & memberships


async def test_users_are_unique_case_insensitively() -> None:
    await db.init_db()
    user = await db.create_user("Alice@Example.com", "Alice", hash_password(GOOD_PASSWORD))
    assert user.email == "alice@example.com" and user.has_password and user.is_active
    assert not user.email_verified and not user.is_instance_admin

    found = await db.get_user_by_email("ALICE@example.com")
    assert found is not None and found.id == user.id
    assert await db.get_user_by_email("nobody@example.com") is None
    assert await db.get_user_by_email("not an email") is None

    with pytest.raises(IntegrityError):
        await db.create_user("alice@EXAMPLE.com", "Alice again")
    assert await db.count_users() == 1


async def test_memberships_one_per_org_and_user() -> None:
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme")
    user = await db.create_user("bob@example.com", "Bob")

    await db.add_membership(org["id"], user.id, "owner")
    membership = await db.get_membership(org["id"], user.id)
    assert membership is not None and membership.role == "owner" and membership.org_slug == "acme"
    assert [m.org_id for m in await db.list_memberships(user.id)] == [org["id"]]

    with pytest.raises(IntegrityError):
        await db.add_membership(org["id"], user.id, "viewer")


# --------------------------------------------------------------------------- sessions


async def _user() -> db.UserRecord:
    await db.init_db()
    return await db.create_user("carol@example.com", "Carol", hash_password(GOOD_PASSWORD))


async def _set_session(session_id: str, **values) -> None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(update(SessionRow).where(SessionRow.id == session_id).values(**values))
        await session.commit()


async def test_session_lookup_and_token_never_stored() -> None:
    user = await _user()
    token, created = await db.create_session(user.id, None, "203.0.113.7", "pytest-agent")

    found = await db.get_session_by_token(token)
    assert found is not None and found.id == created.id and found.user_id == user.id
    assert await db.get_session_by_token(token + "x") is None
    assert await db.get_session_by_token("") is None

    _, maker = _get_sessionmaker()
    async with maker() as session:
        stored = (await session.execute(select(SessionRow.token_hash))).scalars().all()
        dump = " ".join(str(v) for v in (await session.execute(text("SELECT * FROM sessions"))).all())
    assert stored == [hash_token(token)]
    assert token not in dump, "the raw session token must never be written to the database"


async def test_revoked_expired_and_deactivated_sessions_are_rejected() -> None:
    user = await _user()

    token, s = await db.create_session(user.id, None)
    assert await db.revoke_session(s.id) is True
    assert await db.get_session_by_token(token) is None
    assert await db.revoke_session(s.id) is False  # already revoked

    token, s = await db.create_session(user.id, None)
    await _set_session(s.id, expires_at=utcnow() - timedelta(seconds=1))
    assert await db.get_session_by_token(token) is None, "idle expiry"

    token, s = await db.create_session(user.id, None)
    await _set_session(s.id, absolute_expires_at=utcnow() - timedelta(seconds=1))
    assert await db.get_session_by_token(token) is None, "absolute expiry"

    token, s = await db.create_session(user.id, None)
    await db.update_user(user.id, is_active=False)
    assert await db.get_session_by_token(token) is None, "deactivated users are locked out immediately"


async def test_sliding_expiry_extends_but_never_past_absolute_limit() -> None:
    user = await _user()
    token, s = await db.create_session(user.id, None)
    now = utcnow()

    # used an hour after it was last seen: expiry slides forward
    await _set_session(s.id, last_seen_at=now - timedelta(hours=1), expires_at=now + timedelta(days=1))
    refreshed = await db.get_session_by_token(token)
    assert refreshed.expires_at > now + timedelta(days=13)

    # near the absolute limit: expiry is capped at it
    cap = now + timedelta(hours=2)
    await _set_session(s.id, last_seen_at=now - timedelta(hours=1), absolute_expires_at=cap)
    capped = await db.get_session_by_token(token)
    assert abs((capped.expires_at - cap).total_seconds()) < 1


async def test_sign_out_everywhere_keeps_the_current_session_if_asked() -> None:
    user = await _user()
    t1, s1 = await db.create_session(user.id, None)
    t2, _ = await db.create_session(user.id, None)
    t3, _ = await db.create_session(user.id, None)
    assert len(await db.list_user_sessions(user.id)) == 3

    assert await db.revoke_user_sessions(user.id, except_session_id=s1.id) == 2
    assert await db.get_session_by_token(t1) is not None
    assert await db.get_session_by_token(t2) is None and await db.get_session_by_token(t3) is None
    assert [s.id for s in await db.list_user_sessions(user.id)] == [s1.id]

    other = await db.create_user("dave@example.com", "Dave")
    assert await db.revoke_session(s1.id, user_id=other.id) is False, "can't revoke someone else's session"


async def test_failed_sign_in_counting() -> None:
    await db.init_db()
    for _ in range(3):
        await db.record_auth_event("login", False, email="eve@example.com", ip_address="198.51.100.1")
    await db.record_auth_event("login", True, email="eve@example.com", ip_address="198.51.100.1")
    await db.record_auth_event("login", False, email="other@example.com", ip_address="198.51.100.2")

    window = timedelta(minutes=15)
    assert await db.count_recent_failures(email="eve@example.com", within=window) == 3
    assert await db.count_recent_failures(ip_address="198.51.100.2", within=window) == 1
    assert await db.count_recent_failures(email="eve@example.com", within=timedelta(seconds=0)) == 0
