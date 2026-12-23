import { Key } from 'aws-cdk-lib/aws-kms'
new Key(this, 'B', { enableKeyRotation: true })
new Key(this, 'C', { keySpec: KeySpec.RSA_2048 })
