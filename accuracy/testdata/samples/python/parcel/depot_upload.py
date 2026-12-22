"""Sends the route files to the depots every evening."""
import logging
from pathlib import Path

import paramiko

log = logging.getLogger("parcel.upload")

KEY_FILE = "/etc/parcel/upload_key"
OLD_KEY_FILE = "/etc/parcel/upload_key_2016"


def route_files(folder: Path):
    return sorted(folder.glob("*.route"))


def upload(host, folder: Path):
    """Depots with the current server image."""
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    key = paramiko.Ed25519Key.from_private_key_file(KEY_FILE)
    client.connect(host, username="routes", pkey=key, timeout=20)
    try:
        sftp = client.open_sftp()
        for path in route_files(folder):
            sftp.put(str(path), f"/incoming/{path.name}")
            log.info("sent %s to %s", path.name, host)
    finally:
        client.close()


def upload_to_old_depot(host, folder: Path):
    """The depots that still run the 2016 image."""
    transport = paramiko.Transport((host, 22))
    options = transport.get_security_options()
    options.kex = ("diffie-hellman-group14-sha256",)
    options.ciphers = ("aes256-ctr",)
    transport.connect(username="routes", pkey=paramiko.RSAKey(filename=OLD_KEY_FILE))
    try:
        sftp = paramiko.SFTPClient.from_transport(transport)
        for path in route_files(folder):
            sftp.put(str(path), f"/in/{path.name}")
    finally:
        transport.close()
