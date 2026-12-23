"""Signatures on delivery notes, made with a key in AWS KMS."""

import hashlib
import logging

import boto3

log = logging.getLogger("northquay.documents")

SIGNING_ALGORITHM = "RSASSA_PSS_SHA_256"
ACCEPTED_SPECS = ("RSA_3072", "RSA_4096")


class DocumentSigner:
    def __init__(self, region, alias="alias/delivery-notes"):
        self._kms = boto3.client("kms", region_name=region)
        self._alias = alias

    def provision(self, owner):
        response = self._kms.create_key(
            Description="Signs delivery notes",
            Tags=[
                {"TagKey": "owner", "TagValue": owner},
                {"TagKey": "service", "TagValue": "documents"},
            ],
            KeyUsage="SIGN_VERIFY",
            KeySpec="RSA_3072",
        )
        key_id = response["KeyMetadata"]["KeyId"]
        self._kms.create_alias(AliasName=self._alias, TargetKeyId=key_id)
        log.info("made an RSA_3072 key for %s", self._alias)
        return key_id

    def check_key(self):
        metadata = self._kms.describe_key(KeyId=self._alias)["KeyMetadata"]
        if metadata["KeySpec"] not in ACCEPTED_SPECS:
            raise RuntimeError(f"{self._alias} has key type {metadata['KeySpec']}")

    def sign(self, document: bytes) -> bytes:
        digest = hashlib.sha256(document).digest()
        response = self._kms.sign(
            KeyId=self._alias,
            Message=digest,
            MessageType="DIGEST",
            SigningAlgorithm=SIGNING_ALGORITHM,
        )
        return response["Signature"]

    def is_valid(self, document: bytes, signature: bytes) -> bool:
        try:
            response = self._kms.verify(
                KeyId=self._alias,
                Message=hashlib.sha256(document).digest(),
                MessageType="DIGEST",
                Signature=signature,
                SigningAlgorithm=SIGNING_ALGORITHM,
            )
        except self._kms.exceptions.KMSInvalidSignatureException:
            return False
        return response["SignatureValid"]

    def public_key(self) -> bytes:
        return self._kms.get_public_key(KeyId=self._alias)["PublicKey"]

    def retire(self, key_id, days=30):
        self._kms.disable_key(KeyId=key_id)
        self._kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=days)
        log.info("key %s goes away in %d days", key_id, days)
