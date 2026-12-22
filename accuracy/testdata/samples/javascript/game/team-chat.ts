const { subtle } = globalThis.crypto;

const ROOM_KEY = { name: 'AES-GCM', length: 256 };

export interface ChatMessage {
  from: string;
  iv: Uint8Array<ArrayBuffer>;
  body: ArrayBuffer;
}

export async function newPlayerKeys(): Promise<CryptoKeyPair> {
  return subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

export async function loadPlayerKey(raw: ArrayBuffer): Promise<CryptoKey> {
  return subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
}

/** Gives both players the same result, whoever opens the room. */
export async function openRoom(
  mine: CryptoKey,
  theirs: CryptoKey,
  roomId: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const shared = await subtle.deriveBits({ name: 'ECDH', public: theirs }, mine, 256);
  const base = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: roomId,
      info: new Uint8Array(),
    },
    base,
    256,
  );
  return subtle.importKey('raw', bits, ROOM_KEY, false, ['encrypt', 'decrypt']);
}

export class Room {
  private readonly key: CryptoKey;
  private readonly me: string;

  constructor(key: CryptoKey, me: string) {
    this.key = key;
    this.me = me;
  }

  async write(text: Uint8Array<ArrayBuffer>): Promise<ChatMessage> {
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const body = await subtle.encrypt({ name: 'AES-GCM', iv }, this.key, text);
    return { from: this.me, iv, body };
  }

  async read(message: ChatMessage): Promise<ArrayBuffer> {
    return subtle.decrypt({ name: 'AES-GCM', iv: message.iv }, this.key, message.body);
  }
}
