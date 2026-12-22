"""Storage for patient records. Every record is one row in the vault table."""
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_SIZE = 12


class RecordDamaged(Exception):
    pass


class RecordVault:
    def __init__(self, master_key, store):
        self._master_key = master_key
        self._store = store

    def _record_key(self, patient_id):
        info = b"record:" + patient_id.encode()
        return HKDF(hashes.SHA256(), length=32, salt=None, info=info).derive(self._master_key)

    def save(self, patient_id, record):
        nonce = os.urandom(NONCE_SIZE)
        plain = json.dumps(record).encode()
        body = AESGCM(self._record_key(patient_id)).encrypt(nonce, plain, patient_id.encode())
        self._store.put(patient_id, version=2, nonce=nonce, body=body)

    def load(self, patient_id):
        row = self._store.get(patient_id)
        if row.version == 1:
            return json.loads(self._load_v1(row))
        aead = AESGCM(self._record_key(patient_id))
        try:
            return json.loads(aead.decrypt(row.nonce, row.body, patient_id.encode()))
        except InvalidTag as exc:
            raise RecordDamaged(patient_id) from exc

    def _load_v1(self, row):
        # Records from before the move to the new building
        decryptor = Cipher(algorithms.AES(self._master_key), modes.CTR(row.nonce)).decryptor()
        return decryptor.update(row.body) + decryptor.finalize()

    def rename(self, old_id, new_id):
        record = self.load(old_id)
        self.save(new_id, record)
        self._store.delete(old_id)
