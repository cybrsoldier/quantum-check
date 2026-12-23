import boto3
from google.cloud import kms
aws = boto3.client('kms')
aws.sign(KeyId=k, SigningAlgorithm='ECDSA_SHA_256')
gcp_kms.asymmetric_decrypt(request=r)
my_kms.asymmetric_sign(request=r)
def f():
    client = boto3.client('kms')
    client.encrypt(KeyId=k, Plaintext=p)
def g():
    client = boto3.client('s3')
    client.encrypt(KeyId=k, Plaintext=p)
settings: dict = {'KeySpec': 'RSA_2048'}
aws.create_key(**settings)
