#include <cstdio>
#include <memory>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>

namespace bookshop {

using Bytes = std::vector<unsigned char>;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Work = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

Key new_ledger_key()
{
    return Key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"), EVP_PKEY_free);
}

Key new_auditor_key()
{
    return Key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384"), EVP_PKEY_free);
}

Key load_key(const std::string &path)
{
    std::FILE *file = std::fopen(path.c_str(), "r");
    if (file == nullptr)
        return Key(nullptr, EVP_PKEY_free);
    EVP_PKEY *key = PEM_read_PrivateKey(file, nullptr, nullptr, nullptr);
    std::fclose(file);
    return Key(key, EVP_PKEY_free);
}

// Ties each line of the ledger to the line before it.
bool chain(const Bytes &previous, Bytes &out)
{
    unsigned int size = 0;
    out.resize(EVP_MAX_MD_SIZE);
    if (EVP_Digest(previous.data(), previous.size(), out.data(), &size, EVP_sha384(), nullptr) != 1)
        return false;
    out.resize(size);
    return true;
}

// The caller keeps what the auditor needs to look at the month later.
bool close_month(const Bytes &ledger, Bytes &seal, Key &key)
{
    key = new_ledger_key();
    Work work(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::size_t size = 0;

    if (!key || !work)
        return false;
    if (EVP_DigestSignInit_ex(work.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) != 1)
        return false;
    if (EVP_DigestSign(work.get(), nullptr, &size, ledger.data(), ledger.size()) != 1)
        return false;
    seal.resize(size);
    return EVP_DigestSign(work.get(), seal.data(), &size, ledger.data(), ledger.size()) == 1;
}

}  // namespace bookshop
