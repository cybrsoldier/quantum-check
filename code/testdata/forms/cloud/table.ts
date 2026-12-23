import { KMSClient, CreateKeyCommand, SignCommand } from '@aws-sdk/client-kms'
const SPECS = { rsa: 'RSA_2048', ec: 'ECC_NIST_P256' }
const METHODS: Record<string, string> = { rsa: 'RSASSA_PSS_SHA_256' }
const LABELS = { rsa: 'RSA_3072' }
const pick = (kind: string): string => { return SPECS[kind] }
const DEFAULT_KEY_SPEC = 'RSA_4096'
const OLD_KEY_SPEC = 'ECC_NIST_P384'
async function make(kind: string, spec?: string): Promise<void> {
  const chosen = spec ?? pick(kind)
  await client.send(new CreateKeyCommand({ KeySpec: chosen }))
  const method = METHODS[kind]
  await client.send(new SignCommand({ KeyId: id, Message: data, SigningAlgorithm: method }))
}
make('rsa', DEFAULT_KEY_SPEC)
if (chosen === OLD_KEY_SPEC) console.log(LABELS[kind])
