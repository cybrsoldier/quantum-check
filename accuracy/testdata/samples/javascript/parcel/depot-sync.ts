import * as crypto from 'node:crypto';
import { crc32 } from 'node:zlib';
import { Client, type ConnectConfig } from 'ssh2';
import nacl from 'tweetnacl';

interface Depot {
  host: string;
  user: string;
  key: Buffer;
}

interface ManifestEntry {
  file: string;
  algorithm: string;
  sum: string;
  frame: number;
}

const algorithms: ConnectConfig['algorithms'] = {
  kex: ['curve25519-sha256'],
  serverHostKey: ['ssh-ed25519'],
  cipher: ['aes256-gcm@openssh.com'],
  hmac: ['hmac-sha2-256'],
};

export function openDepot(depot: Depot): Promise<Client> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    client.once('ready', () => resolve(client));
    client.once('error', reject);
    client.connect({
      host: depot.host,
      username: depot.user,
      privateKey: depot.key,
      algorithms,
    });
  });
}

export function manifestIsOurs(manifest: Uint8Array, seal: Uint8Array, key: Uint8Array): boolean {
  return nacl.sign.detached.verify(manifest, seal, key);
}

export function fileIsWhole(content: Buffer, entry: ManifestEntry): boolean {
  if (entry.algorithm === 'md5') {
    throw new Error(`${entry.file}: ask the depot for a newer manifest`);
  }
  const found = crypto.createHash(entry.algorithm).update(content).digest('hex');
  return found === entry.sum;
}

export function frameIsWhole(frame: Buffer, entry: ManifestEntry): boolean {
  return crc32(frame) === entry.frame;
}
