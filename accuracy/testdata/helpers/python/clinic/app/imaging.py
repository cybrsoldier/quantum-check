"""Takes in X-ray images and hands them to the archive of the hospital group."""
import logging
from pathlib import Path

import pydicom
import requests

from app import config
from app.vault import fingerprint, fingerprint_file

log = logging.getLogger(__name__)


class DamagedImageError(ValueError):
    pass


def receive(path: Path, sent_checksum: str) -> dict:
    """The older X-ray machine in room 2 sends its own checksum next to the image."""
    if fingerprint_file(path, "md5") != sent_checksum.strip().lower():
        raise DamagedImageError(path.name)

    image = pydicom.dcmread(path, stop_before_pixels=True)
    return {
        "study": str(image.StudyInstanceUID),
        "description": str(image.get("StudyDescription", "")),
        "content_id": fingerprint_file(path),
        "path": str(path),
    }


def send_to_archive(entry: dict) -> str:
    data = Path(entry["path"]).read_bytes()
    answer = requests.post(
        f"{config.ARCHIVE_URL}/studies/{entry['study']}",
        data=data,
        headers={
            "X-Site": config.SITE_NAME,
            "X-Checksum": fingerprint(data, config.ARCHIVE_DIGEST),
        },
        timeout=60,
    )
    answer.raise_for_status()
    log.info("study %s archived", entry["study"])
    return answer.json()["id"]


def thumbnail_name(entry: dict, width: int) -> str:
    label = f"{entry['study']}:{width}".encode("ascii")
    return fingerprint(label, algorithm="sha1")[:16] + ".png"
