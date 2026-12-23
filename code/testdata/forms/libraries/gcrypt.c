#include <gcrypt.h>
#include <gnutls/crypto.h>
#include <blake3.h>
void f(void) {
  gcry_md_open(&m, GCRY_MD_SHA1, GCRY_MD_FLAG_HMAC | GCRY_MD_FLAG_SECURE);
  gcry_md_open(&m, GCRY_MD_SHA256, GCRY_MD_FLAG_SECURE | GCRY_MD_FLAG_HMAC);
  gcry_md_hash_buffers(GCRY_MD_SHA256, GCRY_MD_FLAG_HMAC, d, iov, 2);
  gcry_cipher_open(&c, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305, 0);
  gcry_cipher_open(&c, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_AESWRAP, 0);
  gcry_cipher_open(&c, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM_SIV, 0);
  gcry_cipher_open(&c, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CBC, 0);
  gcry_md_open(&m, GCRY_MD_MD4, 0);
  gnutls_privkey_generate(k, algo, 2048, 0);
  gnutls_privkey_generate(k, GNUTLS_PK_RSA_OAEP, 3072, 0);
  gnutls_x509_privkey_generate(k, GNUTLS_PK_RSA, 2048, 0);
  gnutls_hmac_fast(GNUTLS_MAC_AES_CMAC_128, k, 16, t, n, d);
  gnutls_hmac_fast(GNUTLS_MAC_AES_GMAC_256, k, 16, t, n, d);
  gnutls_hmac_fast(GNUTLS_MAC_UMAC_96, k, 16, t, n, d);
  gnutls_hmac_fast(GNUTLS_MAC_SHA256, k, 16, t, n, d);
  gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_128_SIV_GCM, &k, &iv);
  gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_256_XTS, &k, &iv);
  blake3_hasher_init(&h);
  blake3_hasher_init_keyed(&h, k);
  blake3_hasher_init_derive_key(&h, "c");
}
