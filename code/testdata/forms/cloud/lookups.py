import boto3
kms = boto3.client("kms")
rows = Key.objects.exclude(key_spec="RSA_2048")
rows = Key.objects.get(key_spec="RSA_3072")
rows = session.query(Key).filter_by(key_spec="RSA_4096").all()
if meta == {"KeySpec": "ECC_NIST_P256"}: raise Bad()
log.warning("x", extra={"KeySpec": "ECC_NIST_P384"})
mock.create_key.return_value = {"KeyMetadata": {"KeySpec": "ECC_NIST_P521"}}
