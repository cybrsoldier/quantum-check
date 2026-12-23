"""Partner companies that bring parcels to us or deliver for us abroad."""
import os

import httpx

from parcelpost import keys, tokens

PARTNER_KEY_BITS = 3072


def enrol_partner(name: str) -> dict:
    """A partner gets one key for the secrets it sends and one for its bookings."""
    transport_key = keys.make_rsa_key(PARTNER_KEY_BITS)
    booking_key = keys.make_curve_key()
    return {
        "name": name,
        "transport": keys.public_pem(transport_key),
        "booking": keys.public_pem(booking_key),
        "private": (transport_key, booking_key),
    }


def enrol_customs_office(country: str):
    """Customs offices have rules of their own, the settings follow them."""
    bits = int(os.environ[f"CUSTOMS_KEY_BITS_{country}"])
    return keys.make_rsa_key(bits)


def renew_group_key():
    return keys.make_rsa_key(bits=4096)


def announce(url: str, shipment: dict) -> str:
    key = keys.load_key(os.environ["PARTNER_TOKEN_KEY_FILE"])
    token = tokens.issue("parcelpost", key, minutes=5, algorithm="RS256", scope="announce")
    answer = httpx.post(url, json=shipment, headers={"Authorization": f"Bearer {token}"})
    answer.raise_for_status()
    return answer.json()["reference"]


def receive_webhook_secret(partner: dict, wrapped: bytes) -> bytes:
    transport_key, _ = partner["private"]
    return keys.open_secret(transport_key, wrapped)
