const { KMSClient, CreateKeyCommand } = require('@aws-sdk/client-kms')
function a() { const p = {}; p.KeySpec = 'RSA_2048'; p.KeyUsage = 'ENCRYPT_DECRYPT'; return new CreateKeyCommand(p) }
function b() { const p = {}; p.KeySpec = 'ECC_NIST_P256'; p.KeyUsage = 'SIGN_VERIFY'; return new CreateKeyCommand(p) }
kms.createKey({ KeySpec: 'RSA_4096', KeyUsage: 'ENCRYPT_DECRYPT' }, (err, a) => {
  save({ KeyUsage: 'SIGN_VERIFY' })
})
kms.createKey({ KeySpec: 'RSA_3072' }, function (err, a) {
  save({ KeyUsage: 'SIGN_VERIFY' })
})
