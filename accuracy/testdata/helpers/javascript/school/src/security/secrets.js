import { createCipheriv, createDecipheriv, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { SignJWT, jwtVerify } from 'jose';

const derive = promisify(scrypt);
const ISSUER = 'https://portal.meadow.example.org';
const COST = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await derive(password, salt, 32, COST);
  return `${salt.toString('hex')}.${hash.toString('hex')}`;
}

export async function passwordMatches(password, stored) {
  const [salt, hash] = stored.split('.').map((part) => Buffer.from(part, 'hex'));
  return timingSafeEqual(await derive(password, salt, 32, COST), hash);
}

export function closePaper(key, content) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  const body = Buffer.concat([cipher.update(content), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), body]);
}

export function openPaper(key, sealed) {
  const nonce = sealed.subarray(0, 12);
  const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  decipher.setAuthTag(sealed.subarray(12, 28));
  return Buffer.concat([decipher.update(sealed.subarray(28)), decipher.final()]);
}

export async function issuePass(subject, key, { alg = 'HS256', lifetime = '8h', ...claims } = {}) {
  const pass = new SignJWT(claims).setProtectedHeader({ alg }).setIssuer(ISSUER);
  return pass.setSubject(String(subject)).setIssuedAt().setExpirationTime(lifetime).sign(key);
}

export async function readPass(pass, key, alg = 'HS256') {
  const { payload } = await jwtVerify(pass, key, { issuer: ISSUER, algorithms: [alg] });
  return payload;
}

/** Settings for every connection that the portal opens or accepts. */
export function tlsOptions(lowest = 'TLSv1.2') {
  return {
    minVersion: lowest,
    honorCipherOrder: true,
  };
}
