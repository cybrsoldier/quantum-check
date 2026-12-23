"""Protects the parts of a patient record that must not be readable in the database."""
import base64
import hashlib
import hmac
import os

import bcrypt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app import config

NONCE_SIZE = 12
CHUNK = 64 * 1024


class SealedFieldError(ValueError):
    """The stored value was changed or belongs to another field."""


def field_key(purpose: str) -> bytes:
    kdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose.encode())
    return kdf.derive(config.master_secret())


def seal(purpose: str, text: str) -> str:
    nonce = os.urandom(NONCE_SIZE)
    cipher = AESGCM(field_key(purpose))
    body = cipher.encrypt(nonce, text.encode("utf-8"), purpose.encode())
    return base64.urlsafe_b64encode(nonce + body).decode("ascii")


def unseal(purpose: str, value: str) -> str:
    raw = base64.urlsafe_b64decode(value)
    cipher = AESGCM(field_key(purpose))
    try:
        body = cipher.decrypt(raw[:NONCE_SIZE], raw[NONCE_SIZE:], purpose.encode())
    except InvalidTag as error:
        raise SealedFieldError(purpose) from error
    return body.decode("utf-8")


def lookup_hash(value: str) -> str:
    """Lets us find a record by a number that is only stored sealed."""
    wanted = value.replace(" ", "").upper().encode("utf-8")
    return hmac.new(field_key("lookup"), wanted, hashlib.sha256).hexdigest()


def fingerprint(data: bytes, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm)
    for start in range(0, len(data), CHUNK):
        digest.update(data[start : start + CHUNK])
    return digest.hexdigest()


def fingerprint_file(path, algorithm: str = "sha256") -> str:
    with open(path, "rb") as handle:
        return fingerprint(handle.read(), algorithm)


def hash_password(password: str, rounds: int = 12) -> bytes:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds))


def password_matches(password: str, stored: bytes) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), stored)
