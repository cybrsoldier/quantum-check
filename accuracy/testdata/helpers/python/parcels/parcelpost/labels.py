"""Makes the labels that go on a parcel."""
import base64
import json
from dataclasses import dataclass

import segno
from cryptography.hazmat.primitives import hashes

from parcelpost.keys import LabelSigner

CUSTOMS_CURVE = "P-384"

_domestic = LabelSigner("P-256", hashes.SHA256())
_abroad = LabelSigner(CUSTOMS_CURVE, hashes.SHA384())


@dataclass
class Parcel:
    number: str
    postcode: str
    country: str
    grams: int


def _signer_for(parcel: Parcel) -> LabelSigner:
    return _domestic if parcel.country == "NL" else _abroad


def label_text(parcel: Parcel) -> str:
    payload = json.dumps(
        [parcel.number, parcel.postcode, parcel.country, parcel.grams],
        separators=(",", ":"),
    ).encode("utf-8")
    signature = _signer_for(parcel).sign(payload)
    parts = (base64.b85encode(payload), base64.b85encode(signature))
    return b" ".join(parts).decode("ascii")


def is_ours(parcel: Parcel, payload: bytes, signature: bytes) -> bool:
    return _signer_for(parcel).verify(payload, signature)


def print_label(parcel: Parcel, folder) -> str:
    target = f"{folder}/{parcel.number}.svg"
    segno.make(label_text(parcel), error="q").save(target, scale=4)
    return target


def depot_notice() -> dict:
    """Every depot gets this in the morning, before the first van leaves."""
    return {"domestic": _domestic.public_pem(), "abroad": _abroad.public_pem()}
