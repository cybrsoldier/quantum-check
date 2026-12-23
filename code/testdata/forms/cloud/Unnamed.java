import software.amazon.awssdk.services.kms.model.*;
class A extends Base { String f() {
  KeyMetadata metadata = getClient().createKey(CreateKeyRequest.builder().keySpec(KeySpec.RSA_2048).build()).keyMetadata();
  return metadata.keyId(); } }
