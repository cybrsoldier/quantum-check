"""Handshake between a game client and the lobby server."""
import hashlib

import oqs
from nacl import bindings, secret, signing
from nacl.exceptions import BadSignatureError

KEM_NAME = "ML-KEM-768"


class HandshakeFailed(Exception):
    pass


class ClientHandshake:
    def __init__(self, server_key):
        self._server_key = server_key
        self._kem = oqs.KeyEncapsulation(KEM_NAME)
        self._private = None

    def hello(self):
        public, self._private = bindings.crypto_box_keypair()
        return public + self._kem.generate_keypair()

    def finish(self, reply):
        """Returns the box that both sides use for the chat and the moves."""
        try:
            payload = signing.VerifyKey(self._server_key).verify(reply)
        except BadSignatureError as exc:
            raise HandshakeFailed("unknown lobby server") from exc
        server_public, ciphertext = payload[:32], payload[32:]
        first = bindings.crypto_scalarmult(self._private, server_public)
        second = self._kem.decap_secret(ciphertext)
        key = hashlib.blake2b(first + second, digest_size=32, person=b"lobby-v3").digest()
        return secret.SecretBox(key)


def update_is_genuine(update, signature, public_key):
    """Called by the launcher before it installs a new version of the game."""
    with oqs.Signature("ML-DSA-65") as verifier:
        return verifier.verify(update, signature, public_key)
