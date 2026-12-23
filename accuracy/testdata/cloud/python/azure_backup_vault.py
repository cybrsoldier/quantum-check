"""Protects the nightly backups with keys in Azure Key Vault."""

import os

from azure.identity import DefaultAzureCredential
from azure.keyvault.keys import KeyClient, KeyCurveName, KeyType
from azure.keyvault.keys.crypto import (
    CryptographyClient,
    KeyWrapAlgorithm,
    SignatureAlgorithm,
)
from azure.keyvault.secrets import SecretClient
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class BackupVault:
    def __init__(self, vault_url):
        self.credential = DefaultAzureCredential()
        self.keys = KeyClient(vault_url=vault_url, credential=self.credential)
        self.secrets = SecretClient(vault_url=vault_url, credential=self.credential)

    def create_keys(self):
        self.keys.create_rsa_key("backup-wrap", tags={"team": "storage"})
        self.keys.create_rsa_key("partner-exchange", size=4096, hardware_protected=True)
        self.keys.create_ec_key("backup-index", curve=KeyCurveName.p_384)
        self.keys.create_key("terminal-login", KeyType.ec, curve=KeyCurveName.p_256)

    def seal(self, archive: bytes) -> dict:
        data_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        body = AESGCM(data_key).encrypt(nonce, archive, None)

        wrapping_key = self.keys.get_key("backup-wrap")
        crypto = CryptographyClient(wrapping_key, credential=self.credential)
        wrapped = crypto.wrap_key(KeyWrapAlgorithm.rsa_oaep_256, data_key)
        return {
            "key_id": wrapped.key_id,
            "data_key": wrapped.encrypted_key,
            "nonce": nonce,
            "body": body,
        }

    def unseal(self, sealed: dict) -> bytes:
        crypto = CryptographyClient(sealed["key_id"], credential=self.credential)
        data_key = crypto.unwrap_key(KeyWrapAlgorithm.rsa_oaep_256, sealed["data_key"]).key
        return AESGCM(data_key).decrypt(sealed["nonce"], sealed["body"], None)

    def sign_index(self, digest: bytes) -> bytes:
        index_key = self.keys.get_key("backup-index")
        signer = CryptographyClient(index_key, self.credential)
        return signer.sign(SignatureAlgorithm.es384, digest).signature

    def storage_account(self) -> str:
        return self.secrets.get_secret("backup-storage-account").value

    def rotate_all(self):
        for properties in self.keys.list_properties_of_keys():
            if properties.enabled and not properties.managed:
                self.keys.rotate_key(properties.name)

    def remove(self, name):
        self.keys.begin_delete_key(name).wait()
