import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.*;
class A {
  void f() {
    KeyMetadata metadata = getClient().createKey(CreateKeyRequest.builder().keySpec(KeySpec.RSA_2048).keyUsage(KeyUsageType.SIGN_VERIFY).build()).keyMetadata();
    KeyMetadata keyMetadata = service.createKey(CreateKeyRequest.builder().keySpec(KeySpec.RSA_3072).build()).keyMetadata();
    KeyMetadata meta2 = service.createKey(CreateKeyRequest.builder().keySpec(KeySpec.RSA_4096).build()).keyMetadata();
    KeyMetadata m3Metadata = kmsClient.createKey(r -> r.keySpec(KeySpec.ECC_NIST_P256)).keyMetadata();
    KeyMetadata m4Metadata = factory.create(r -> r.keySpec(KeySpec.ECC_NIST_P384)).keyMetadata();
  }
  CompletableFuture<Void> g() {
    return kmsAsync.createKey(r -> r.keySpec(KeySpec.ECC_NIST_P521).keyUsage(KeyUsageType.ENCRYPT_DECRYPT)).thenAccept(r -> { log(r); });
  }
}
