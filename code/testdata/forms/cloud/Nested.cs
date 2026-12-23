using Google.Cloud.Kms.V1;
class G { void F() {
  var key = new CryptoKey() { Purpose = CryptoKeyPurpose.AsymmetricSign, VersionTemplate = new CryptoKeyVersionTemplate() { Algorithm = CryptoKeyVersionAlgorithm.EcSignP256Sha256 } };
  client.CreateCryptoKey(new CreateCryptoKeyRequest() { CryptoKey = new CryptoKey() { VersionTemplate = new CryptoKeyVersionTemplate() { Algorithm = CryptoKeyVersionAlgorithm.RsaSignPss2048Sha256 } } });
} }
