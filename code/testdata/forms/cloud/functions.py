import boto3
kms = boto3.client('kms')
kms.create_key(**build(spec))
kms.create_key(KeySpec=pick(x))
raise Bad(message="RSA_2048")
def pick(x):
    return "RSA_3072"
Keys.objects.filter(key_spec="RSA_4096")
mock.create_key.assert_called_with(KeySpec="ECC_NIST_P256")
