#include <openssl/evp.h>
#include <psa/crypto.h>
void f(void) {
  EVP_get_cipherbyname("aes-256-xts");
  EVP_get_cipherbyname("AES-256-GCM-SIV");
  EVP_CIPHER_fetch(NULL, "AES-256-OCB", NULL);
  EVP_CIPHER_fetch(NULL, "AES-256-WRAP", NULL);
  EVP_get_cipherbyname("id-aes256-GCM");
  EVP_get_cipherbyname("aes-128-cfb8");
  EVP_get_cipherbyname(SN_aes_256_cbc);
  EVP_seed_cfb128();
  EVP_aes_256_cbc_hmac_sha256();
  psa_aead_encrypt(k, PSA_ALG_GCM, n, 12, a, 1, p, 2, c, 3, &l);
  psa_cipher_encrypt(k, PSA_ALG_CBC_PKCS7, p, 2, c, 3, &l);
  psa_aead_encrypt(k, PSA_ALG_CHACHA20_POLY1305, n, 12, a, 1, p, 2, c, 3, &l);
  psa_set_key_type(&a, PSA_KEY_TYPE_DES);
}
