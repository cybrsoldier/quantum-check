import { KMSClient, CreateKeyCommand } from '@aws-sdk/client-kms'
class A { private readonly spec: KeySpec = 'RSA_2048'
  make(kind: string) { return new CreateKeyCommand({ KeySpec: this.spec }) } }
const SPECS = { sign: 'ECC_NIST_P256', wrap: 'RSA_4096' }
new CreateKeyCommand({ KeySpec: SPECS[usage] })
const settings: CreateKeyCommandInput = {
  KeySpec: 'ECC_NIST_P384', KeyUsage: 'SIGN_VERIFY' }
new CreateKeyCommand(settings)
const more: Record<string, unknown> = { KeyUsage: 'SIGN_VERIFY' }
more.KeySpec = 'RSA_3072'
new CreateKeyCommand(more)
