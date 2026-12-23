import {
  constants,
  createHash,
  generateKeyPairSync,
  sign as signBytes,
  verify as verifyBytes,
  type KeyObject,
} from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519';

export type Curve = 'P-256' | 'P-384';
export type Digest = 'sha256' | 'sha384' | 'sha512';

export interface KeyPair {
  publicKey: KeyObject;
  privateKey: KeyObject;
}

export function newRsaPair(bits: number = 3072): KeyPair {
  return generateKeyPairSync('rsa', { modulusLength: bits });
}

export function newCurvePair(namedCurve: Curve): KeyPair {
  return generateKeyPairSync('ec', { namedCurve });
}

export function digest(data: string | Buffer, algorithm: Digest = 'sha256'): string {
  return createHash(algorithm).update(data).digest('hex');
}

const PSS = {
  padding: constants.RSA_PKCS1_PSS_PADDING,
  saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
};

export function signStatement(text: string, key: KeyObject): Buffer {
  return signBytes('sha256', Buffer.from(text), { key, ...PSS });
}

export function statementIsGenuine(text: string, key: KeyObject, signature: Buffer): boolean {
  return verifyBytes('sha256', Buffer.from(text), { key, ...PSS }, signature);
}

/** The app on the phone holds the other half and confirms each transfer with it. */
export function confirmedByPhone(message: string, signature: string, phoneKey: string): boolean {
  return ed25519.verify(signature, Buffer.from(message), phoneKey);
}
