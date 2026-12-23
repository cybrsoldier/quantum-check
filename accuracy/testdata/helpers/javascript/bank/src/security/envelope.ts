import {
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  randomBytes,
  type CipherGCMTypes,
  type KeyObject,
} from 'node:crypto';

export interface EnvelopeOptions {
  cipher?: CipherGCMTypes;
}

const KEY_LENGTHS: Record<string, number> = { 'aes-128-gcm': 16, 'aes-256-gcm': 32 };

function deriveKey(secret: Buffer, purpose: string, length: number): Buffer {
  return Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), purpose, length));
}

export function sharedSecret(ours: KeyObject, theirs: string): Buffer {
  return diffieHellman({ privateKey: ours, publicKey: createPublicKey(theirs) });
}

export class Envelope {
  readonly #cipher: CipherGCMTypes;
  readonly #key: Buffer;

  constructor(secret: Buffer, purpose: string, { cipher = 'aes-256-gcm' }: EnvelopeOptions = {}) {
    this.#cipher = cipher;
    this.#key = deriveKey(secret, purpose, KEY_LENGTHS[cipher] ?? 32);
  }

  close(content: Buffer): Buffer {
    const iv = randomBytes(12);
    const cipher = createCipheriv(this.#cipher, this.#key, iv);
    const body = Buffer.concat([cipher.update(content), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]);
  }

  open(envelope: Buffer): Buffer {
    const decipher = createDecipheriv(this.#cipher, this.#key, envelope.subarray(0, 12));
    decipher.setAuthTag(envelope.subarray(12, 28));
    return Buffer.concat([decipher.update(envelope.subarray(28)), decipher.final()]);
  }
}
