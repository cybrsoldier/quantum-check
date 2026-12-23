import { KeyClient } from '@azure/keyvault-keys'
export interface CreateRsaKeyOptions { name: string }
class CreateEcKeyOptions { a = 1 }
class B { options(): CreateRsaKeyOptions { return this.x } }
const o: CreateRsaKeyOptions = { keySize: 4096 }
await client.createRsaKey('n', o)
const p = { curve: 'P-384' }
await client.createEcKey('n', p)
const jwk = { kty: 'EC', crv: 'P-256' }
const client = new KeyClient(u, c)
await client.importKey('x', { kty: 'RSA', n, e })
