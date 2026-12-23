import { KMSClient } from '@aws-sdk/client-kms'
const shared = mlKem.deriveSharedSecret(cipherText)
const mac = hasher.generateMac(x)
