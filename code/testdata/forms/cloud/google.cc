#include <google/cloud/kms/v1/key_management_client.h>
std::string Store::AsymmetricDecrypt(std::string const& text) { return impl(text); }
void Store::Make(CreateCryptoKeyRequest request) { }
class Mine : public CreateCryptoKeyRequest { };
struct CreateCryptoKeyRequest { };
auto x = client.AsymmetricDecrypt(name, text);
