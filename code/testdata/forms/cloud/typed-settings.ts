import { KMS } from 'aws-sdk'
const kms = new KMS()
export async function create(): Promise<string> {
  try {
    const params: KMS.CreateKeyRequest = { KeySpec: 'RSA_2048', KeyUsage: 'SIGN_VERIFY' }
    const out = await kms.createKey(params).promise()
    return out.KeyMetadata!.KeyId
  } catch (e) { throw e }
}
export function options(): object {
  if (x) { return { KeySpec: 'RSA_3072' } }
  return { KeySpec: 'RSA_4096' }
}
