"""Customer accounts for the book shop: sign in, password change, profile."""
import hashlib
import time

import argon2
import bcrypt
from argon2.exceptions import VerifyMismatchError

MIN_LENGTH = 10

hasher = argon2.PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


class PasswordTooShort(ValueError):
    pass


def set_password(customer, password):
    if len(password) < MIN_LENGTH:
        raise PasswordTooShort(f"Please use at least {MIN_LENGTH} characters")
    customer.password_hash = hasher.hash(password)
    customer.password_changed_at = int(time.time())
    customer.save()


def check_password(customer, password):
    """Check a password and move accounts from the older shops to the new format."""
    stored = customer.password_hash
    if stored.startswith("$argon2"):
        try:
            return hasher.verify(stored, password)
        except VerifyMismatchError:
            return False

    if ":" in stored:
        matches = _check_2014_shop(stored, password)
    else:
        matches = bcrypt.checkpw(password.encode(), stored.encode())

    if matches:
        set_password(customer, password)
    return matches


def _check_2014_shop(stored, password):
    # Format of the first shop: rounds:salt:hex
    rounds, salt, expected = stored.split(":")
    derived = hashlib.pbkdf2_hmac(
        "sha1",
        password.encode(),
        salt.encode(),
        int(rounds),
    )
    return derived == bytes.fromhex(expected)


def avatar_url(email):
    name = hashlib.md5(email.strip().lower().encode(), usedforsecurity=False).hexdigest()
    return f"https://avatars.example.org/{name}?s=80"


def hash_tags(text):
    """Return the #words a customer used in a review."""
    return [word[1:] for word in text.split() if word.startswith("#")]
