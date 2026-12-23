import boto3
spec = os.environ.get("KEY_SPEC") or "RSA_2048"
boto3.client("kms").create_key(KeySpec=spec)
