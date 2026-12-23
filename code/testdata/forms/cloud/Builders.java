import software.amazon.awssdk.services.kms.model.*;
class A { void f() {
  CreateKeyRequest.Builder b = CreateKeyRequest.builder();
  b.keySpec(spec);
  kms.createKey(b.build());
  var a = CreateKeyRequest.builder();
  a.keySpec(KeySpec.RSA_2048);
  kms.createKey(a.build());
  kms.createKey(request(spec));
  KeyMetadata m = KeyMetadata.builder().keySpec(KeySpec.RSA_3072).build();
  assertEquals(KeySpec.RSA_4096, m.keySpec());
} }
