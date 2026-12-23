"""The app of the driver: signing in to a round and handing over parcels."""
import os
from dataclasses import dataclass, field
from datetime import datetime

from parcelpost import tokens
from parcelpost.keys import load_key, public_pem


@dataclass
class Handover:
    parcel: str
    strokes: list = field(default_factory=list)
    signed_by: str = ""
    signed_at: datetime | None = None


def start_round(driver: str, van: str) -> str:
    key = load_key(os.environ["DRIVER_TOKEN_KEY_FILE"])
    return tokens.issue(driver, key, minutes=600, van=van)


def start_handheld(serial: str) -> str:
    """The handhelds from before 2021 only know a shared secret."""
    secret = os.environ["HANDHELD_SECRET"]
    return tokens.issue(serial, secret, minutes=720, algorithm="HS256")


def who_is_driving(token: str) -> str:
    key = load_key(os.environ["DRIVER_TOKEN_KEY_FILE"])
    return tokens.subject_of(token, public_pem(key))


def which_handheld(token: str) -> str:
    return tokens.read(token, os.environ["HANDHELD_SECRET"], "HS256")["sub"]


def sign(handover: Handover, strokes: list, name: str) -> Handover:
    """Keeps what the receiver draws with a finger on the screen."""
    if len(strokes) < 2:
        raise ValueError("please sign in the box")
    handover.strokes = strokes
    handover.signed_by = name.strip()
    handover.signed_at = datetime.now()
    return handover


def hand_over(db, parcel: str, strokes: list, name: str) -> None:
    done = sign(Handover(parcel), strokes, name)
    db.save_handover(done.parcel, done.signed_by, done.signed_at, done.strokes)
