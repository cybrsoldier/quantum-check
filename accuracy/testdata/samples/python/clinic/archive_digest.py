"""Nightly archive of scanned letters. Settings are in archive.toml."""
import hashlib
import hmac
import tomllib
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

CONFIG = Path("/etc/clinic/archive.toml")
CIPHERS = {
    "aes-gcm": AESGCM,
    "chacha20": ChaCha20Poly1305,
}


def load_config(path=CONFIG):
    with path.open("rb") as fh:
        return tomllib.load(fh)["archive"]


class Archive:
    def __init__(self, config, key):
        self.digest_name = config["digest"]
        self.mac_name = config["mac"]
        self.key = key
        self.cipher = CIPHERS[config["cipher"]](key)

    def fingerprint(self, path):
        with path.open("rb") as fh:
            return hashlib.file_digest(fh, self.digest_name).hexdigest()

    def tag(self, manifest):
        return hmac.new(self.key, manifest, self.mac_name).hexdigest()

    def seal(self, nonce, scan):
        return self.cipher.encrypt(nonce, scan, None)


def index_line(path, description):
    """One line of the index that the front desk prints."""
    check = zlib.crc32(path.read_bytes())
    return "\t".join([path.name, f"{check:08x}", description]) + "\n"


def run(folder, key):
    archive = Archive(load_config(), key)
    lines = [f"{archive.fingerprint(p)}  {p.name}" for p in sorted(folder.glob("*.pdf"))]
    manifest = "\n".join(lines).encode()
    (folder / "MANIFEST").write_bytes(manifest)
    (folder / "MANIFEST.tag").write_text(archive.tag(manifest))
