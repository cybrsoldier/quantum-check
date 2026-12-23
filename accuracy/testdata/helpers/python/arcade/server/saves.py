"""Saved games: in the cloud, on the handheld and from the first edition."""
import json
import os
import zlib

from server.security import SaveCipher, open_first_edition, short_id

HANDHELD_KEY_BITS = 128


class SaveError(Exception):
    pass


def _secret():
    return bytes.fromhex(os.environ["ARCADE_SAVE_SECRET"])


def cloud_cipher(player_id):
    return SaveCipher(_secret(), player_id)


def handheld_cipher(player_id):
    # Has to match the firmware of the handheld.
    return SaveCipher(_secret(), player_id, key_bits=HANDHELD_KEY_BITS)


def store(bucket, player_id, state, handheld=False):
    cipher = handheld_cipher(player_id) if handheld else cloud_cipher(player_id)
    packed = zlib.compress(json.dumps(state).encode("utf-8"))
    name = short_id("save", player_id, state["slot"])
    bucket.put(name, cipher.close(packed))
    return name


def load(bucket, player_id, slot, handheld=False):
    blob = bucket.get(short_id("save", player_id, slot))
    if blob is None:
        raise SaveError("no saved game in this slot")
    cipher = handheld_cipher(player_id) if handheld else cloud_cipher(player_id)
    return json.loads(zlib.decompress(cipher.open(blob)))


def import_first_edition(blob):
    """Players may bring along the games they saved on the old cartridge."""
    packed = open_first_edition(os.environb[b"ARCADE_CARTRIDGE_SECRET"], blob[4:])
    if zlib.crc32(packed) != int.from_bytes(blob[:4], "little"):
        raise SaveError("this saved game is damaged")
    return json.loads(packed)
