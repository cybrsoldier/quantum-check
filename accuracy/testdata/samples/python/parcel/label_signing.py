"""Parcel labels, the receipts from the driver tablets, and new depots."""
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

TABLET_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENYTw4E5fnI5SttVqzJRY2FSLsVMG
GYLAZA/nXfEEV/S8cqG9LrirJtJYKvimTRLdt+k3jM6vnsiCjU3VahT7Tg==
-----END PUBLIC KEY-----
"""


class SignatureBox:
    """The place on the paper label where the customer writes."""

    def __init__(self, x, y, width=60, height=18):
        self.x, self.y = x, y
        self.width, self.height = width, height

    def draw(self, canvas):
        canvas.rect(self.x, self.y, self.width, self.height)
        canvas.text(self.x + 2, self.y + 2, "Received by")


def new_label_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def sign_label(key, label):
    return key.sign(label.encode(), padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())


def receipt_is_genuine(receipt, signature):
    tablet_key = serialization.load_pem_public_key(TABLET_PUBLIC_KEY)
    try:
        tablet_key.verify(signature, receipt, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def prepare_depot(depot):
    """Returns the two objects that the setup page offers for download."""
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{depot}.example.com")])
    request = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA384())
    return key, request
