import { CreateKeyCommand } from '@aws-sdk/client-kms'
type X = Base & { KeySpec: 'ECC_NIST_P521' }
type Y = Readonly<{ KeySpec: 'RSA_2048' }>
type Z = { a: string } | { KeySpec: 'RSA_3072' }
type W<T> = T extends { KeySpec: 'RSA_4096' } ? 1 : 2
interface I { get(o: { KeySpec: 'ECC_NIST_P256' }): void; b: { KeySpec: 'ECC_NIST_P384' } }
let v: { KeySpec: 'SM2' }
const g = <T extends { KeySpec: 'ECC_SECG_P256K1' }>(o: T) => o
