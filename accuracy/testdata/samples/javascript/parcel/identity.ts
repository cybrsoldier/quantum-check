import {
  CompactEncrypt,
  SignJWT,
  createRemoteJWKSet,
  generateKeyPair,
  importSPKI,
  jwtVerify,
} from 'jose';

const ISSUER = 'https://login.example.com';
const AUDIENCE = 'https://api.example.com';

const partnerKeys = createRemoteJWKSet(new URL('https://partner.example.org/keys.json'));

export interface Driver {
  id: string;
  depot: string;
  mayOpenLockers: boolean;
}

export async function newServiceKeys() {
  return generateKeyPair('ES256', { extractable: true });
}

export async function badgeFor(driver: Driver, privateKey: CryptoKey): Promise<string> {
  return new SignJWT({ depot: driver.depot, lockers: driver.mayOpenLockers })
    .setProtectedHeader({ alg: 'ES256', typ: 'JWT' })
    .setSubject(driver.id)
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime('12h')
    .sign(privateKey);
}

export async function partnerFrom(token: string): Promise<string> {
  const { payload } = await jwtVerify(token, partnerKeys, {
    audience: AUDIENCE,
    algorithms: ['ES256', 'Ed25519'],
  });
  if (!payload.sub) {
    throw new Error('the partner did not say who is calling');
  }
  return payload.sub;
}

/** Address data for a partner that delivers the last mile. */
export async function packAddress(address: Uint8Array, partnerPem: string): Promise<string> {
  const key = await importSPKI(partnerPem, 'RSA-OAEP-256');
  return new CompactEncrypt(address).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(key);
}
