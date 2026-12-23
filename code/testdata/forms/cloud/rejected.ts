import { KMSClient, CreateKeyCommand, SignCommand } from '@aws-sdk/client-kms'
const unsupportedSpec = 'RSA_2048'
const oldKeySpec = 'RSA_3072'
if (meta.KeySpec === unsupportedSpec || meta.KeySpec === oldKeySpec) throw new Error('no')
const { spec } = settings
await client.send(new CreateKeyCommand({ KeySpec: spec }))
