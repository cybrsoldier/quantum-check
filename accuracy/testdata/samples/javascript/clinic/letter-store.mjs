import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { deserialize, serialize } from 'node:v8';

const CURRENT_VERSION = 2;

export function keyForClinic(passphrase, clinicId) {
  return scryptSync(passphrase, `letters:${clinicId}`, 32, { N: 2 ** 15, maxmem: 2 ** 26 });
}

export class LetterStore {
  constructor(folder, key) {
    this.folder = folder;
    this.key = key;
  }

  pathOf(id) {
    return join(this.folder, `${id}.letter`);
  }

  async save(letter) {
    const iv = randomBytes(12);
    const cipher = createCipheriv(
      'aes-256-gcm',
      this.key,
      iv,
    );
    const body = Buffer.concat([cipher.update(letter.text, 'utf8'), cipher.final()]);
    const record = {
      version: CURRENT_VERSION,
      tag: cipher.getAuthTag(),
      iv,
      body,
    };
    await writeFile(this.pathOf(letter.id), serialize(record), { mode: 0o600 });
  }

  async open(id) {
    const record = deserialize(await readFile(this.pathOf(id)));
    if (record.version < CURRENT_VERSION) {
      return this.openOldRecord(record);
    }
    const decipher = createDecipheriv('aes-256-gcm', this.key, record.iv);
    decipher.setAuthTag(record.tag);
    return decipher.update(record.body, undefined, 'utf8') + decipher.final('utf8');
  }

  // Letters from before 2021 carry their own settings in the record.
  openOldRecord({ scheme, iv, body }) {
    const reader = createDecipheriv(scheme, this.key, iv);
    return Buffer.concat([reader.update(body), reader.final()]).toString('utf8');
  }
}
