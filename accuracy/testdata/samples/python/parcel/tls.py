"""Connections of the parcel service: the public API, the depots and the scanners."""
import socket
import ssl

from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context

DEPOT_CIPHERS = "ECDHE+AESGCM"
SCANNER_PORT = 8883


def api_server_context(cert_file, key_file):
    """Used by the public API at api.example.com."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ecdh_curve("prime256v1")
    context.load_cert_chain(cert_file, key_file)
    return context


def open_scanner(host, ca_file):
    # The handheld scanners from 2012 can not be updated any more.
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1
    raw = socket.create_connection((host, SCANNER_PORT), timeout=5)
    return context.wrap_socket(raw, server_hostname=host)


class DepotAdapter(HTTPAdapter):
    """Requests adapter for the depots, mounted on https://depot.example.com."""

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = create_urllib3_context(ciphers=DEPOT_CIPHERS)
        return super().init_poolmanager(*args, **kwargs)
