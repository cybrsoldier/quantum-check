#include <functional>
#include <memory>
#include <stdexcept>
#include <string>

#include <openssl/ssl.h>

namespace bookshop {

struct ContextFree {
    void operator()(SSL_CTX *ctx) const { SSL_CTX_free(ctx); }
};
using Context = std::unique_ptr<SSL_CTX, ContextFree>;

static void check(int ok, const char *what)
{
    if (ok != 1)
        throw std::runtime_error(std::string("store client: ") + what);
}

// Connection to the publishers. The caller adds the trusted issuers.
Context publisher_context()
{
    Context ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx)
        throw std::bad_alloc();

    check(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION), "version");
    check(SSL_CTX_set_cipher_list(ctx.get(), "ECDHE-ECDSA-CHACHA20-POLY1305"), "old list");
    check(SSL_CTX_set_ciphersuites(ctx.get(), "TLS_AES_256_GCM_SHA384"), "new list");
    check(SSL_CTX_set1_groups_list(ctx.get(), "X25519MLKEM768:X25519"), "groups");
    check(SSL_CTX_set1_sigalgs_list(ctx.get(), "ECDSA+SHA256"), "proofs");
    return ctx;
}

// Spreads the publishers over the connections that are open.
std::size_t slot_for(const std::string &host, std::size_t slots)
{
    return std::hash<std::string>{}(host) % slots;
}

}  // namespace bookshop
