#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
void f(void) {
  CryptGenKey(p, desiredAlg, 0, &k);
  CryptGenKey(p, seedAlg, 0, &k);
  CryptGenKey(p, CALG_3DES, 0, &k);
  CryptCreateHash(p, algId, 0, 0, &h);
  BCryptOpenAlgorithmProvider(&h, BCRYPT_CHACHA20_POLY1305_ALGORITHM, NULL, 0);
  BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_CMAC_ALGORITHM, NULL, 0);
  BCryptOpenAlgorithmProvider(&h, BCRYPT_RC2_ALGORITHM, NULL, 0);
  BCryptOpenAlgorithmProvider(&h, BCRYPT_MD4_ALGORITHM, NULL, 0);
  BCryptOpenAlgorithmProvider(&h, BCRYPT_XTS_AES_ALGORITHM, NULL, 0);
}
