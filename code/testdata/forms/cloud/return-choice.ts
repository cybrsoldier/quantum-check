import { CreateKeyCommand } from '@aws-sdk/client-kms'
class A {
  specFor(kind: string): KeySpec {
    return kind === 'rsa' ? 'RSA_2048' : 'ECC_NIST_P256'
  }
  go() { return client.send(new CreateKeyCommand({ KeySpec: this.specFor(kind) })) }
}
