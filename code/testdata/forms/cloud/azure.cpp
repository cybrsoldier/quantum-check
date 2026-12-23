#include <azure/keyvault/keys.hpp>
using namespace Azure::Security::KeyVault::Keys;
void f() {
  auto options = CreateRsaKeyOptions("n");
  options.KeySize = 4096;
  client.CreateRsaKey(options);
  cryptoClient.Sign(SignatureAlgorithm::RS256, digest);
  cryptoClient.Encrypt(EncryptParameters::RsaOaepParameters(data));
  client.CreateKey("n", KeyVaultKeyType::Ec);
}
