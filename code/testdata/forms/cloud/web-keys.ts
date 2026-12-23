import { KeyClient } from '@azure/keyvault-keys'
import jwt from 'jsonwebtoken'
const t = jwt.sign(
  payload,
  key,
  { algorithm: 'ES256' },
)
const k = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y }, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
const cryptoClient = new CryptographyClient(id, c)
await cryptoClient.sign(
  'RS256', digest)
await client.createRsaKey('n', { tags: { size: 5 }, keySize: 2048 })
