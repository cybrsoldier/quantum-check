#include <stddef.h>
#include <stdint.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#else
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/des3.h>
#include <wolfssl/wolfcrypt/hmac.h>
#endif

/* The reader at the door sends the badge number and 32 bytes after it. */
int badge_mac(const uint8_t *key, size_t key_len,
              const uint8_t *badge, size_t badge_len, uint8_t out[32])
{
#ifdef __APPLE__
    CCHmac(kCCHmacAlgSHA256, key, key_len, badge, badge_len, out);
    return 0;
#else
    Hmac h;

    if (wc_HmacInit(&h, NULL, INVALID_DEVID) != 0
        || wc_HmacSetKey(&h, WC_SHA256, key, (word32)key_len) != 0
        || wc_HmacUpdate(&h, badge, (word32)badge_len) != 0)
        return -1;
    return wc_HmacFinal(&h, out);
#endif
}

/* Badges of the first series, still used in the old building. */
int badge_open_old(const uint8_t key[24], const uint8_t iv[8],
                   const uint8_t *in, size_t len, uint8_t *out)
{
#ifdef __APPLE__
    size_t moved = 0;

    return CCCrypt(kCCDecrypt, kCCAlgorithm3DES, 0, key, 24, iv, in, len, out, len, &moved);
#else
    Des3 des;

    if (wc_Des3Init(&des, NULL, INVALID_DEVID) != 0
        || wc_Des3_SetKey(&des, key, iv, DES_DECRYPTION) != 0)
        return -1;
    return wc_Des3_CbcDecrypt(&des, out, in, (word32)len);
#endif
}
