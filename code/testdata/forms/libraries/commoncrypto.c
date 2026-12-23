#include <CommonCrypto/CommonCrypto.h>
void f(void) {
  CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionPKCS7Padding, key, kCCKeySizeAES256, iv, in, n, out, m, &k);
  CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 32, iv, in, n, out, m, &k);
  CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionPKCS7Padding, key, len, iv, in, n, out, m, &k);
  CCCrypt(kCCEncrypt, kCCAlgorithm3DES, 0, key, 24, iv, in, n, out, m, &k);
}
