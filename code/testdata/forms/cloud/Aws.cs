using Amazon.KeyManagementService.Model;
class A { object F() { var r = new CreateKeyRequest() { KeySpec = KeySpec.RSA_2048 }; return r; }
 object G(object x) { if (x is { KeySpec: "RSA_4096" }) { } return new KeyMetadata { KeySpec = KeySpec.RSA_3072 }; }
}
record CreateKeyRequest(string A);
