"""Reads and writes save games. Older versions of the game used other formats."""
import json
import struct

from Crypto.Cipher import AES, ARC4, DES3
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import unpad

MAGIC = b"SAVE"
CURRENT = 4


class UnknownVersion(ValueError):
    pass


def player_key(passphrase, salt):
    return scrypt(passphrase, salt, key_len=32, N=2**15, r=8, p=1)


def write_save(state, passphrase):
    salt = get_random_bytes(16)
    cipher = AES.new(player_key(passphrase, salt), AES.MODE_GCM)
    body, tag = cipher.encrypt_and_digest(json.dumps(state).encode())
    return MAGIC + struct.pack("B", CURRENT) + salt + cipher.nonce + tag + body


def read_save(blob, passphrase, install_id):
    if blob[:4] != MAGIC:
        raise UnknownVersion("not a save game")
    version, rest = blob[4], blob[5:]
    if version == 1:
        return json.loads(ARC4.new(install_id).decrypt(rest))
    if version == 2:
        padded = DES3.new(install_id[:24], DES3.MODE_CBC, iv=rest[:8]).decrypt(rest[8:])
        return json.loads(unpad(padded, 8))
    if version != CURRENT:
        raise UnknownVersion(version)

    salt, nonce, tag, body = rest[:16], rest[16:32], rest[32:48], rest[48:]
    cipher = AES.new(player_key(passphrase, salt), AES.MODE_GCM, nonce=nonce)
    return json.loads(cipher.decrypt_and_verify(body, tag))


def slot_name(slot, state):
    level = state.get("level", 1)
    return f"slot{slot:02d}-level{level}.sav"
