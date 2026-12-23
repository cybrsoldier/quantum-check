import { KMSClient, CreateKeyCommand } from '@aws-sdk/client-kms'
const OPTIONS = [{ value: 'RSA_2048' }, { value: 'ECC_NIST_P256' }]
type Kind = 'RSA_3072'
enum Specs { SIGN = 'RSA_4096', OTHER = 'ECC_NIST_P384' }
throw new Bad({ message: 'ECC_NIST_P521' })
const c = new CreateKeyCommand({ KeySpec: form.value })
const d = new CreateKeyCommand({ KeySpec: kind })
const e = new CreateKeyCommand({ KeySpec: Specs.SIGN })
