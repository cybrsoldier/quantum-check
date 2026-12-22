import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

export interface Label {
  parcel: string;
  depot: string;
  bytes: Uint8Array;
}

export interface SignedLabel extends Label {
  seal: Uint8Array;
}

/** What the customer draws with a finger on the driver's screen. */
export interface Signature {
  strokes: Array<Array<{ x: number; y: number }>>;
  drawnAt: Date;
}

export function newPrinter() {
  const { secretKey, publicKey } = ed25519.keygen();
  return { secretKey, publicKey, createdAt: new Date() };
}

export function sealLabel(label: Label, secretKey: Uint8Array): SignedLabel {
  return { ...label, seal: ed25519.sign(label.bytes, secretKey) };
}

// Handhelds from the second series have their own chip.
export function scanIsOurs(scan: Uint8Array, seal: Uint8Array, handheld: Uint8Array): boolean {
  return p256.verify(seal, scan, handheld);
}

export function shortCode(label: Label): Uint8Array {
  return blake2b(label.bytes, { dkLen: 20 });
}

export async function photoId(photo: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const state = sha3_256.create();
  for await (const part of photo) {
    state.update(part);
  }
  return state.digest();
}
