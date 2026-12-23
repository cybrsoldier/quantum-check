import boto3
kms = boto3.client("kms")
SPECS = {"rsa": "RSA_2048", "ec": "ECC_NIST_P256"}
def make(kind):
    spec = SPECS[kind]
    return kms.create_key(KeySpec=spec, KeyUsage="SIGN_VERIFY")
