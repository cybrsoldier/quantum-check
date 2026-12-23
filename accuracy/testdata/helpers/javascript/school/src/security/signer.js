import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;
const encoder = new TextEncoder();

async function newKeyPair(namedCurve) {
  return subtle.generateKey({ name: 'ECDSA', namedCurve }, true, ['sign', 'verify']);
}

/** Signs the documents that a pupil takes along to another school. */
export class DocumentSigner {
  #keys;
  #hash;

  constructor(keys, hash) {
    this.#keys = keys;
    this.#hash = hash;
  }

  static async create({ curve = 'P-256', hash = 'SHA-256' } = {}) {
    return new DocumentSigner(await newKeyPair(curve), hash);
  }

  async sign(text) {
    const scheme = { name: 'ECDSA', hash: this.#hash };
    const signature = await subtle.sign(scheme, this.#keys.privateKey, encoder.encode(text));
    return Buffer.from(signature).toString('base64url');
  }

  async verify(text, signature) {
    const scheme = { name: 'ECDSA', hash: this.#hash };
    const given = Buffer.from(signature, 'base64url');
    return subtle.verify(scheme, this.#keys.publicKey, given, encoder.encode(text));
  }

  async publicKey() {
    return subtle.exportKey('jwk', this.#keys.publicKey);
  }
}
