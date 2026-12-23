"""Short lived tokens for drivers, their handhelds and partner companies."""
from datetime import datetime, timedelta, timezone

import jwt

ISSUER = "https://id.parcelpost.example.com"


class TokenError(Exception):
    pass


def issue(subject: str, key, minutes: int = 30, algorithm: str = "ES256", **claims) -> str:
    now = datetime.now(timezone.utc)
    body = {
        "iss": ISSUER,
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(minutes=minutes),
        **claims,
    }
    return jwt.encode(body, key, algorithm=algorithm)


def read(token: str, key, algorithm: str = "ES256") -> dict:
    try:
        return jwt.decode(token, key, algorithms=[algorithm], issuer=ISSUER)
    except jwt.InvalidTokenError as error:
        raise TokenError(str(error)) from error


def subject_of(token: str, key, algorithm: str = "ES256") -> str:
    return read(token, key, algorithm)["sub"]
