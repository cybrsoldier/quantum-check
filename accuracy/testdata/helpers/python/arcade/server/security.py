"""Everything of the game server that has to do with secrets."""
import hashlib
import ssl

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from Crypto.Cipher import AES, ARC4
from Crypto.Protocol.KDF import scrypt
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

TLS_VERSIONS = {
    "1.2": ssl.TLSVersion.TLSv1_2,
    "1.3": ssl.TLSVersion.TLSv1_3,
}

_passwords = PasswordHasher(time_cost=3, memory_cost=64 * 1024)


def hash_password(password):
    return _passwords.hash(password)


def check_password(stored, password):
    try:
        return _passwords.verify(stored, password)
    except VerifyMismatchError:
        return False


def short_id(*parts):
    text = "\x1f".join(str(part) for part in parts)
    return hashlib.blake2b(text.encode("utf-8"), digest_size=16).hexdigest()


def tls_context(minimum="1.2", ca_file=None):
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = TLS_VERSIONS[minimum]
    return context


class SaveCipher:
    """Keeps a saved game closed, so that players cannot give themselves gold."""

    def __init__(self, secret, player_id, key_bits=256):
        salt = f"save:{player_id}".encode("utf-8")
        self._key = scrypt(secret, salt, key_bits // 8, N=2**14, r=8, p=1)

    def close(self, state):
        cipher = AES.new(self._key, AES.MODE_GCM)
        body, tag = cipher.encrypt_and_digest(state)
        return cipher.nonce + tag + body

    def open(self, blob):
        cipher = AES.new(self._key, AES.MODE_GCM, nonce=blob[:16])
        return cipher.decrypt_and_verify(blob[32:], blob[16:32])


def open_first_edition(secret, blob):
    return ARC4.new(secret, drop=768).decrypt(blob)


class ScoreSeal:
    def __init__(self, seed):
        self._key = SigningKey(seed)

    def stamp(self, line):
        return self._key.sign(line.encode("utf-8")).signature

    def holds(self, line, signature):
        try:
            self._key.verify_key.verify(line.encode("utf-8"), signature)
        except BadSignatureError:
            return False
        return True
