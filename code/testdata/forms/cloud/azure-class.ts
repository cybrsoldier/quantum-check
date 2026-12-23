import { KeyClient } from '@azure/keyvault-keys'
class A {
  async s(name: string): Promise<KeyVaultKey> { const r = await this.keyClient.createKey(name, 'RSA'); return r }
  async t(name: string): Promise<KeyVaultKey> { if (x) { return this.keyClient.createEcKey(name, { curve: 'P-256' }) } }
}
