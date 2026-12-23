using Azure.Security.KeyVault.Keys;
class A { void F(KeyClient client, CryptographyClient c) {
 var o = new CreateRsaKeyOptions("b") { KeySize = 4096 };
 client.CreateRsaKey(o);
 c.Encrypt(EncryptParameters.RsaOaepParameters(d));
 c.Encrypt(EncryptParameters.A256GcmParameters(d));
} }
