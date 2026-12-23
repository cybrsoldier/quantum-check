const { CreateKeyCommand } = require('@aws-sdk/client-kms')
function make(type = 'RSA_2048') { return client.send(new CreateKeyCommand({ KeySpec: type })) }
