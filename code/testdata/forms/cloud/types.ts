import { KMSClient, CreateKeyCommand } from '@aws-sdk/client-kms'
const s = z.object({ KeySpec: z.literal('RSA_4096') })
const j = Joi.object({ KeySpec: Joi.string().valid('RSA_2048', 'ECC_NIST_P256') })
function f(x: { KeySpec: 'RSA_3072' }): { KeySpec: 'ECC_NIST_P384' } { return x }
class Field { KeySpec: 'ECC_NIST_P521' }
db.find({ keySpec: 'ECC_SECG_P256K1' })
expect(x).toEqual({ KeySpec: 'RSA_2048' })
const y = z as { KeySpec: 'RSA_2048' }
const answer = { KeyMetadata: { KeySpec: 'RSA_4096' } }
