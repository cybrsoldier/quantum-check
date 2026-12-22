import { gcm } from '@noble/ciphers/aes.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export interface ArchiveOwner {
  boxKey: Uint8Array;
  capsuleKey: Uint8Array;
}

export interface SealedRecord {
  sender: Uint8Array;
  capsule: Uint8Array;
  body: Uint8Array;
  proof: Uint8Array;
}

// Nothing is written twice under one name, so this can start at zero.
const FIRST = new Uint8Array(12);

function join(...parts: Uint8Array[]): Uint8Array {
  const size = parts.reduce((sum, part) => sum + part.length, 0);
  const all = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.length;
  }
  return all;
}

export function sealRecord(
  record: Uint8Array,
  owner: ArchiveOwner,
  clinicKey: Uint8Array,
): SealedRecord {
  const once = x25519.keygen();
  const first = x25519.getSharedSecret(once.secretKey, owner.boxKey);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(owner.capsuleKey);

  const key = hkdf(sha512, join(first, sharedSecret), once.publicKey, undefined, 32);
  const body = gcm(key, FIRST).encrypt(record);

  return {
    sender: once.publicKey,
    capsule: cipherText,
    body,
    proof: ml_dsa65.sign(body, clinicKey),
  };
}

export function cameFromClinic(sealed: SealedRecord, clinic: Uint8Array): boolean {
  return ml_dsa65.verify(sealed.proof, sealed.body, clinic);
}
