"""Keys of the parcel service: the one place that makes, reads and uses them."""
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

CURVES = {
    "P-256": ec.SECP256R1(),
    "P-384": ec.SECP384R1(),
}


def make_curve_key(curve: str = "P-256"):
    return ec.generate_private_key(CURVES[curve])


def make_rsa_key(bits: int):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def load_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def public_pem(key) -> str:
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("ascii")


def open_secret(key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    return key.decrypt(
        wrapped,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


class LabelSigner:
    """Signs the code on a label. A signer lives for one working day."""

    def __init__(self, curve: str, digest: hashes.HashAlgorithm):
        self._key = make_curve_key(curve)
        self._digest = digest

    def public_pem(self) -> str:
        return public_pem(self._key)

    def sign(self, payload: bytes) -> bytes:
        return self._key.sign(payload, ec.ECDSA(self._digest))

    def verify(self, payload: bytes, signature: bytes) -> bool:
        try:
            self._key.public_key().verify(signature, payload, ec.ECDSA(self._digest))
        except InvalidSignature:
            return False
        return True
