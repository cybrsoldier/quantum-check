#include <aws/kms/KMSClient.h>
class SignRequest final {
};
SignRequest makeRequest(int a);
SignRequest build();
void f() {
  CreateKeyRequest request(token);
  request.SetKeySpec(KeySpec::RSA_2048);
  client.CreateKey(request);
}
