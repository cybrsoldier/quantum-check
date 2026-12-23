"""Sign in for the staff of the clinic."""
import secrets
from datetime import datetime, timedelta, timezone

from app import config, vault

MAX_ATTEMPTS = 5


class SignInError(Exception):
    pass


def create_account(db, login: str, password: str, role: str) -> None:
    if role == "doctor":
        # Doctors can sign prescriptions, so guessing has to cost more.
        stored = vault.hash_password(password, rounds=14)
    else:
        stored = vault.hash_password(password)
    db.execute(
        "INSERT INTO staff (login, password, role, attempts) VALUES (?, ?, ?, 0)",
        (login.lower(), stored, role),
    )
    db.commit()


def sign_in(db, login: str, password: str) -> dict:
    row = db.execute("SELECT * FROM staff WHERE login = ?", (login.lower(),)).fetchone()
    if row is None or row["attempts"] >= MAX_ATTEMPTS:
        raise SignInError("unknown login or too many attempts")
    if not vault.password_matches(password, row["password"]):
        db.execute("UPDATE staff SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
        db.commit()
        raise SignInError("unknown login or too many attempts")

    session = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(minutes=config.session_minutes(row["role"]))
    db.execute(
        "INSERT INTO sessions (id, staff_id, expires) VALUES (?, ?, ?)",
        (vault.fingerprint(session.encode("ascii")), row["id"], expires.isoformat()),
    )
    db.commit()
    return {"session": session, "expires": expires}
