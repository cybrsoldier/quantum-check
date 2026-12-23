import jwt, asyncssh
from jose import jws
from jwcrypto import jwk
from passlib.context import CryptContext
from passlib.hash import sha512_crypt
jwk.JWK.generate(crv='X25519', kty='OKP')
jwk.JWK.generate(crv='Ed448', kty='OKP')
jwk.JWK.generate(size=1024, alg='RS256', use='sig', kty='RSA')
jwk.JWK.generate(kty='RSA')
jwk.JWK(generate='RSA', size=3072)
jwk.JWK(**data)
CryptContext(schemes=["bcrypt", "md5_crypt"], deprecated=["md5_crypt"])
CryptContext(schemes=["sha512_crypt", "bcrypt"], default="bcrypt")
CryptContext(schemes=["phpass"])
CryptContext(schemes=names)
sha512_crypt.hash(p)
jws.sign(p, k, {"kid": "a"})
jwt.encode(p, k, algorithm="HS512")
asyncssh.generate_private_key("ssh-rsa", key_size=2048)
asyncssh.generate_private_key("ecdsa-sha2-nistp384")
asyncssh.generate_private_key(name)
