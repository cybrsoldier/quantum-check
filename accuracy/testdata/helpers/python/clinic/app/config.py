"""Settings of the clinic service. Everything that differs per site comes from the environment."""
import base64
import os

SITE_NAME = os.environ.get("CLINIC_SITE", "north")
DATABASE_PATH = os.environ.get("CLINIC_DATABASE", "clinic.db")

# The archive of the hospital group tells each site which checksum it accepts.
ARCHIVE_DIGEST = os.environ.get("CLINIC_ARCHIVE_DIGEST", "sha512")
ARCHIVE_URL = os.environ.get("CLINIC_ARCHIVE_URL", "https://archive.example.org/v2")

# Staff at a front desk share a terminal, so their sessions are short.
SESSION_MINUTES = {
    "reception": 20,
    "nurse": 60,
    "doctor": 120,
}


def master_secret() -> bytes:
    value = os.environ["CLINIC_MASTER_SECRET"]
    secret = base64.b64decode(value)
    if len(secret) < 32:
        raise RuntimeError("CLINIC_MASTER_SECRET is too short")
    return secret


def session_minutes(role: str) -> int:
    return SESSION_MINUTES.get(role, 15)
