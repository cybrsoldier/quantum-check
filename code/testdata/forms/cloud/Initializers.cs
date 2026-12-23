using Amazon.KeyManagementService.Model;
class G { void F() {
  var p = new Dictionary<string, string>() { { "KeySpec", "RSA_2048" } };
  await kms.CreateKeyAsync(new CreateKeyRequest(Defaults()) { KeySpec = KeySpec.RSA_3072 });
  CreateKeyRequest r = new() { KeySpec = KeySpec.RSA_4096, KeyUsage = KeyUsageType.SIGN_VERIFY };
  await kms.CreateKeyAsync(r);
  var q = new CreateKeyRequest { KeySpec = big ? KeySpec.ECC_NIST_P521 : KeySpec.ECC_NIST_P256, KeyUsage = KeyUsageType.SIGN_VERIFY };
} }
