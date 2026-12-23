import base64

import pytest
from cryptography.hazmat.primitives import hashes

from parcelpost import tokens
from parcelpost.keys import LabelSigner, make_curve_key, public_pem
from parcelpost.labels import Parcel, is_ours, label_text


@pytest.fixture
def parcel():
    return Parcel(number="3SPP0042", postcode="1012AB", country="NL", grams=740)


def split(text):
    payload, signature = text.encode("ascii").split(b" ")
    return base64.b85decode(payload), base64.b85decode(signature)


def test_label_is_accepted(parcel):
    payload, signature = split(label_text(parcel))
    assert is_ours(parcel, payload, signature)


def test_label_of_another_day_is_refused(parcel):
    payload, _ = split(label_text(parcel))
    yesterday = LabelSigner("P-256", hashes.SHA256())
    assert not is_ours(parcel, payload, yesterday.sign(payload))


def test_token_names_the_driver():
    key = make_curve_key("P-256")
    token = tokens.issue("driver-17", key, van="V-3")
    assert tokens.subject_of(token, public_pem(key)) == "driver-17"


def test_token_with_the_wrong_key_is_refused():
    token = tokens.issue("driver-17", make_curve_key())
    with pytest.raises(tokens.TokenError):
        tokens.read(token, public_pem(make_curve_key()))
