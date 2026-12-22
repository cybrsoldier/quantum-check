#include <array>
#include <optional>
#include <string>
#include <vector>

#include <sodium.h>

namespace game {

using Bytes = std::vector<unsigned char>;
using Key = std::array<unsigned char, 32>;

constexpr std::size_t kNonceSize = 24;
constexpr std::size_t kTagSize = 16;

struct Save {
    std::array<unsigned char, kNonceSize> nonce{};
    Bytes body;
};

bool key_from_password(const std::string &password, const std::array<unsigned char, 16> &salt, Key &key)
{
    return crypto_pwhash(key.data(), key.size(), password.data(), password.size(), salt.data(),
                         3, 64 * 1024 * 1024, crypto_pwhash_ALG_ARGON2ID13) == 0;
}

Save pack(const Bytes &world, const Key &key)
{
    Save save;
    save.body.resize(world.size() + kTagSize);
    randombytes_buf(save.nonce.data(), save.nonce.size());
    crypto_aead_xchacha20poly1305_ietf_encrypt(save.body.data(), nullptr, world.data(), world.size(),
                                               nullptr, 0, nullptr, save.nonce.data(), key.data());
    return save;
}

std::optional<Bytes> unpack(const Save &save, const Key &key)
{
    if (save.body.size() < kTagSize)
        return std::nullopt;
    Bytes world(save.body.size() - kTagSize);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(world.data(), nullptr, nullptr, save.body.data(),
                                                   save.body.size(), nullptr, 0,
                                                   save.nonce.data(), key.data()) != 0)
        return std::nullopt;
    return world;
}

// Two consoles in one home share their saves without the server.
bool pair(Key &rx, Key &tx, const Key &other)
{
    Key mine{}, secret{};
    crypto_kx_keypair(mine.data(), secret.data());
    return crypto_kx_client_session_keys(rx.data(), tx.data(), mine.data(), secret.data(), other.data()) == 0;
}

bool update_is_ours(const Bytes &update, const std::array<unsigned char, 64> &seal, const Key &studio)
{
    return crypto_sign_verify_detached(seal.data(), update.data(), update.size(), studio.data()) == 0;
}

Key world_id(const Bytes &world)
{
    Key id{};
    crypto_generichash(id.data(), id.size(), world.data(), world.size(), nullptr, 0);
    return id;
}

}  // namespace game
