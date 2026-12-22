#include <gcrypt.h>
#include <string.h>

struct record {
    char description[64];
    unsigned char iv[16];
    unsigned char tag[16];
    unsigned char *body;
    size_t body_len;
};

struct store_settings {
    const char *import_cipher;
    unsigned long rounds;
};

int store_key(const struct store_settings *s, const char *phrase,
              const unsigned char *salt, size_t salt_len, unsigned char out[32])
{
    return gcry_kdf_derive(phrase, strlen(phrase), GCRY_KDF_PBKDF2, GCRY_MD_SHA512,
                           salt, salt_len, s->rounds, 32, out) ? -1 : 0;
}

int record_seal(struct record *r, const unsigned char key[32])
{
    gcry_cipher_hd_t hd;
    gcry_error_t err;

    err = gcry_cipher_open(&hd, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0);
    if (err)
        return -1;
    gcry_create_nonce(r->iv, 12);
    err = gcry_cipher_setkey(hd, key, 32);
    if (!err)
        err = gcry_cipher_setiv(hd, r->iv, 12);
    if (!err)
        err = gcry_cipher_encrypt(hd, r->body, r->body_len, NULL, 0);
    if (!err)
        err = gcry_cipher_gettag(hd, r->tag, sizeof(r->tag));
    gcry_cipher_close(hd);
    return err ? -1 : 0;
}

/* Records from another clinic come in the form that clinic has chosen. */
int record_import(struct record *r, const struct store_settings *s,
                  const unsigned char *key, size_t key_len)
{
    gcry_cipher_hd_t in;
    int algo = gcry_cipher_map_name(s->import_cipher);

    if (algo == 0 || gcry_cipher_open(&in, algo, GCRY_CIPHER_MODE_CBC, 0))
        return -1;
    if (gcry_cipher_setkey(in, key, key_len) || gcry_cipher_setiv(in, r->iv, sizeof(r->iv))) {
        gcry_cipher_close(in);
        return -1;
    }
    gcry_error_t err = gcry_cipher_decrypt(in, r->body, r->body_len, NULL, 0);
    gcry_cipher_close(in);
    return err ? -1 : 0;
}
