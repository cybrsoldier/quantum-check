"""Keys of the parcel tracking service in Google Cloud KMS."""

import argparse
import hashlib

from google.cloud import kms
from google.protobuf import duration_pb2, field_mask_pb2

Purpose = kms.CryptoKey.CryptoKeyPurpose
Algorithm = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm

SIGNING_KEYS = {
    "parcel-events": Algorithm.EC_SIGN_P256_SHA256,
    "customs-forms": Algorithm.RSA_SIGN_PSS_3072_SHA256,
    "archive-seals": Algorithm.PQ_SIGN_ML_DSA_65,
}


def create_signing_keys(client: kms.KeyManagementServiceClient, key_ring: str):
    for key_id, algorithm in SIGNING_KEYS.items():
        template = {"algorithm": algorithm}
        client.create_crypto_key(
            request={
                "parent": key_ring,
                "crypto_key_id": key_id,
                "crypto_key": {"purpose": Purpose.ASYMMETRIC_SIGN, "version_template": template},
            }
        )


def create_address_key(client, key_ring):
    key = kms.CryptoKey(
        purpose=Purpose.ENCRYPT_DECRYPT,
        rotation_period=duration_pb2.Duration(seconds=60 * 60 * 24 * 90),
        version_template=kms.CryptoKeyVersionTemplate(
            algorithm=Algorithm.GOOGLE_SYMMETRIC_ENCRYPTION
        ),
    )
    return client.create_crypto_key(parent=key_ring, crypto_key_id="addresses", crypto_key=key)


def protect_address(client, key_name, address):
    response = client.encrypt(request={"name": key_name, "plaintext": address.encode()})
    return response.ciphertext


def read_address(client, key_name, blob):
    return client.decrypt(request={"name": key_name, "ciphertext": blob}).plaintext.decode()


def sign_payload(client, version_name, payload):
    digest = hashlib.sha256(payload).digest()
    response = client.asymmetric_sign(
        request={"name": version_name, "digest": {"sha256": digest}}
    )
    return response.signature


def enlarge_customs_key(client, key_name):
    key = client.get_crypto_key(name=key_name)
    key.version_template.algorithm = Algorithm.RSA_SIGN_PSS_4096_SHA256
    mask = field_mask_pb2.FieldMask(paths=["version_template"])
    client.update_crypto_key(crypto_key=key, update_mask=mask)
    return client.create_crypto_key_version(parent=key_name, crypto_key_version={})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("key_ring")
    parser.add_argument("--create", action="store_true")
    args = parser.parse_args()

    client = kms.KeyManagementServiceClient()
    if args.create:
        create_signing_keys(client, args.key_ring)
        create_address_key(client, args.key_ring)
    for key in client.list_crypto_keys(request={"parent": args.key_ring}):
        print(key.name, key.purpose.name)


if __name__ == "__main__":
    main()
