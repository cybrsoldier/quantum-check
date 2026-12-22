#include <stdio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#define DEPOT_KEY_BITS 2048

/* One for each depot, made on the day it opens. */
RSA *depot_new_key(void)
{
    RSA *key = RSA_new();
    BIGNUM *e = BN_new();

    if (key == NULL || e == NULL || !BN_set_word(e, 65537)
        || !RSA_generate_key_ex(key, DEPOT_KEY_BITS, e, NULL)) {
        RSA_free(key);
        key = NULL;
    }
    BN_free(e);
    return key;
}

EC_KEY *handheld_new_key(void)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);

    if (key != NULL && EC_KEY_generate_key(key) != 1) {
        EC_KEY_free(key);
        return NULL;
    }
    return key;
}

/* Reads the list of parcels in pieces, it can be larger than the memory. */
int route_digest(FILE *list, unsigned char out[32])
{
    unsigned char part[4096];
    size_t n;
    SHA256_CTX ctx;

    if (!SHA256_Init(&ctx))
        return -1;
    while ((n = fread(part, 1, sizeof(part), list)) > 0)
        SHA256_Update(&ctx, part, n);
    if (ferror(list))
        return -1;
    return SHA256_Final(out, &ctx) ? 0 : -1;
}

int depot_sign_route(RSA *key, const unsigned char digest[32],
                     unsigned char *sig, unsigned int *sig_len)
{
    return RSA_sign(NID_sha256, digest, 32, sig, sig_len, key) == 1 ? 0 : -1;
}

int handheld_check(EC_KEY *key, const unsigned char digest[32],
                   const unsigned char *sig, int sig_len)
{
    int rc = ECDSA_verify(0, digest, 32, sig, sig_len, key);

    if (rc < 0)
        fprintf(stderr, "handheld: the message could not be read\n");
    return rc == 1 ? 0 : -1;
}
