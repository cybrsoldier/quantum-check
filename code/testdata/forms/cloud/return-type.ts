import { CreateKeyCommand } from '@aws-sdk/client-kms'
async function make(): Promise<void> {
  const params = { KeySpec: 'RSA_2048', KeyUsage: 'SIGN_VERIFY' }
  await client.send(new CreateKeyCommand(params))
}
