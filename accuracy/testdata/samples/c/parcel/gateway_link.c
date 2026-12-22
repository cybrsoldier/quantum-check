#include <stddef.h>
#include <stdint.h>

#include <mbedtls/ssl.h>
#include <psa/crypto.h>

struct gateway {
    mbedtls_ssl_config conf;
    psa_key_id_t device_key;
};

static const uint16_t gateway_groups[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};

/* The caller clears the structure first and adds the trusted issuers after. */
int gateway_configure(struct gateway *gw)
{
    int rc = mbedtls_ssl_config_defaults(&gw->conf, MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0)
        return rc;

    mbedtls_ssl_conf_min_tls_version(&gw->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_groups(&gw->conf, gateway_groups);
    return 0;
}

/* The weight and the time of each parcel, as the scale has measured them. */
int gateway_sign_report(const struct gateway *gw, const uint8_t *report, size_t len,
                        uint8_t *sig, size_t sig_size, size_t *sig_len)
{
    psa_status_t st = psa_sign_message(gw->device_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                                       report, len, sig, sig_size, sig_len);

    return st == PSA_SUCCESS ? 0 : -1;
}

int gateway_report_id(const uint8_t *report, size_t len, uint8_t id[32])
{
    size_t written = 0;

    if (psa_hash_compute(PSA_ALG_SHA_256, report, len, id, 32, &written) != PSA_SUCCESS)
        return -1;
    return written == 32 ? 0 : -1;
}
