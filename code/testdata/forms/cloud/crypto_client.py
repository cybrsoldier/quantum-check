from azure.keyvault.keys.crypto import CryptographyClient, SignatureAlgorithm
a = CryptographyClient(key, cred).sign("RS256", digest)
b = CryptographyClient(key, cred).sign(SignatureAlgorithm.es256, digest)
c = key_client.get_cryptography_client("a").sign("ES384", digest)
