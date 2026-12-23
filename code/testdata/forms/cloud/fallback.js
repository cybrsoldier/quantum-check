const { CreateKeyCommand } = require('@aws-sdk/client-kms')
const spec = process.env.KEY_SPEC || 'RSA_2048'
const make = () => client.send(new CreateKeyCommand({ KeySpec: spec }))
