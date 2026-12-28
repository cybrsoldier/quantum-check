// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
)

// usingAll puts lines in a method after the using directives. The first one is
// line 3.
func usingAll(spaces string, lines ...string) string {
	source := ""
	for _, name := range strings.Fields(spaces) {
		source += "using " + name + "; "
	}
	return source + "\nclass A { void F() {\n" + strings.Join(lines, "\n") + "\n} }\n"
}

func TestWholeCSharp(t *testing.T) {
	const bc = "Org.BouncyCastle."
	checkBound(t, "Input.cs", []boundCase{
		{"CNG and names", usingAll(dotnet, "CngKey.Create(CngAlgorithm.ECDsaP256, name);", "CngKey.Create(CngAlgorithm.Rsa);", "CngKey.Import(b, CngKeyBlobFormat.EccPublicBlob);", "CngKey.Open(name);", "AsymmetricAlgorithm.Create(\"ECDsa\");", "HMAC.Create(\"HMACSHA1\");", "CryptoConfig.CreateFromName(\"SHA256\");", "CryptoConfig.CreateFromName(name);", "ECCurve.CreateFromFriendlyName(\"secp256k1\");"),
			[]string{"3 ECC P-256 key_generation at_risk", "4 RSA key_generation at_risk", "5 ECC key_loading at_risk", "7 ECC key_generation at_risk", "8 SHA-1 mac at_risk", "9 SHA-256 hash unknown", "6 key_loading unknown", "10 unknown unknown"}},
		{"formatters and KMAC", usingAll(dotnet, "new RSAPKCS1SignatureFormatter(k);", "new RSAOAEPKeyExchangeFormatter(k);", "Kmac256.HashData(k, d, 32);", "new PasswordDeriveBytes(p, s);"),
			[]string{"3 RSA signature at_risk", "4 RSA unknown at_risk", "5 KMAC256 mac unknown", "6 key_derivation unknown"}},
		{"certificates and messages", usingAll(csharpCertificates+" "+dotnetPkcs+" "+dotnetXML, "new X509Store(StoreName.My);", "X509SignatureGenerator.CreateForRSA(k, RSASignaturePadding.Pkcs1);", "r.CreateSelfSigned(a, b);", "c.GetCertHashString();", "c.GetCertHashString(HashAlgorithmName.SHA256);", "new SignedCms(c);", "new EnvelopedCms(c);", "new SignedXml(d);", "EncryptedXml.EncryptKey(a, k, false);"),
			[]string{"4 RSA signature at_risk", "6 SHA-1 unknown unknown", "7 SHA-256 hash unknown", "3 key_loading unknown", "5 signature unknown", "8 signature unknown", "9 encryption unknown", "10 signature unknown", "11 key_wrap unknown"}},
		{"ASP.NET", usingAll("Microsoft.AspNetCore.Identity System.Net.Security", "new PasswordHasher<User>();", "options.UseHttps(certificate);", "new SslServerAuthenticationOptions { ServerCertificate = c };", "k.ConfigureHttpsDefaults(o => { });", "new SslClientAuthenticationOptions { TargetHost = h, EnabledSslProtocols = SslProtocols.Tls13 };"),
			[]string{"3 PBKDF2 key_derivation unknown", "4 TLS key_establishment unknown", "5 TLS key_establishment unknown", "6 TLS key_establishment unknown", "7 TLS protocol_configuration unknown"}},
		{"ASP.NET before Core", usingAll("System.Web.Helpers System.Web.Security", "Crypto.HashPassword(p);", "MachineKey.Protect(b);", "FormsAuthentication.HashPasswordForStoringInConfigFile(p, \"SHA1\");"),
			[]string{"5 SHA-1 unknown unknown", "3 PBKDF2 key_derivation unknown", "4 encryption unknown"}},
		{"tokens", usingAll("Microsoft.IdentityModel.Tokens System.IdentityModel.Tokens.Jwt JWT.Algorithms Jose.keys", "new JwtSecurityTokenHandler();", "new SigningCredentials(k, SecurityAlgorithms.RsaSha256);", "new SigningCredentials(k, method);", "new RS256Algorithm(c);", "new HMACSHA256Algorithm();", "EccKey.New(x, y, d);", "new EncryptingCredentials(k, a, b);"),
			[]string{"4 RSA signature at_risk", "6 RSA signature at_risk", "8 ECC key_loading at_risk", "7 HMAC-SHA-256 mac unknown", "3 signature unknown", "5 signature unknown", "9 encryption unknown"}},
		{"tokens of .NET Framework", usingAll("System.IdentityModel.Tokens", "new JwtSecurityTokenHandler();", "new InMemorySymmetricSecurityKey(b);", "new SigningCredentials(new RsaSecurityKey(k), SecurityAlgorithms.RsaSha256Signature, d);"),
			[]string{"5 RSA key_loading at_risk", "5 RSA signature at_risk", "4 HMAC key_loading unknown", "3 signature unknown"}},
		{"SSH.NET", usingAll("Renci.SshNet Renci.SshNet.Security", "new PasswordConnectionInfo(h, u, p);", "new NetConfClient(h, u, p);", "new RsaKey(b);", "new PrivateKeyAuthenticationMethod(u, f);"),
			[]string{"5 RSA key_loading at_risk", "3 SSH key_establishment unknown", "4 SSH key_establishment unknown", "6 signature unknown"}},
		{"passwords and codes", usingAll("BCryptNet Scrypt OtpNet", "BCrypt.HashPassword(p);", "new ScryptEncoder();", "new Totp(s);", "new Totp(s, 30, OtpHashMode.Sha256);", "new Hotp(s, mode: OtpHashMode.Sha512);"),
			[]string{"5 SHA-1 mac at_risk", "3 bcrypt key_derivation unknown", "4 scrypt key_derivation unknown", "6 HMAC-SHA-256 mac unknown", "7 HMAC-SHA-512 mac unknown"}},
		{"wallets and certificates", usingAll("NBitcoin Certes Nethereum.Signer Chaos.NaCl", "new Key();", "new Key(bytes);", "KeyFactory.NewKey(KeyAlgorithm.ES256);", "KeyFactory.NewKey(KeyAlgorithm.RS256, 4096);", "EthECKey.GenerateKey();", "Ed25519.Sign(m, k);"),
			[]string{"3 ECC secp256k1 key_generation at_risk", "4 ECC secp256k1 key_loading at_risk", "5 ECC P-256 key_generation at_risk", "6 RSA 4096 key_generation at_risk", "7 ECC secp256k1 key_generation at_risk", "8 Ed25519 signature at_risk"}},
		{"Bouncy Castle", usingAll(bc+"Security "+bc+"Crypto.Signers "+bc+"Crypto.Engines "+bc+"Crypto.Operators "+bc+"Crypto.Agreement "+bc+"X509", "DotNetUtilities.GetRsaKeyPair(k);", "new SM2Signer();", "new Asn1SignatureFactory(\"SHA256WITHRSA\", k);", "WrapperUtilities.GetWrapper(\"AESWRAP\");", "new X448Agreement();", "new X509V3CertificateGenerator();", "new IdeaEngine();", "new MLDsaSigner(p, true);", "new Asn1SignatureFactory(name, k);"),
			[]string{"3 RSA key_loading at_risk", "4 ECC SM2 signature at_risk", "5 RSA signature at_risk", "7 ECC x448 key_establishment at_risk", "9 IDEA unknown unknown", "10 ML-DSA signature unknown", "6 AES key_wrap unknown", "8 signature unknown", "11 signature unknown"}},
		{"OpenPGP", usingAll(bc+"Bcpg.OpenPgp", "new PgpKeyPair(PublicKeyAlgorithmTag.RsaGeneral, k, d);", "new PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag.Aes256, true);", "new PgpSignatureGenerator(tag, hash);", "new PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag.TripleDes);"),
			[]string{"3 RSA key_loading at_risk", "6 3DES unknown unknown", "4 AES 256 encryption unknown", "5 signature unknown"}},

		{"names of other namespaces", usingAll("Acme.Keys", "new Key();", "CngKey.Create(name);", "new SignedXml(d);", "BCrypt.HashPassword(p);", "c.GetCertHashString();", "r.CreateSelfSigned(a, b);", "new ConnectionInfo(h);"), nil},
		{"own classes", "using NBitcoin; using Renci.SshNet;\nclass Key { }\nclass ConnectionInfo { }\nclass B { void F() {\n  new Key();\n  new ConnectionInfo(h);\n} }\n",
			[]string{"5 ECC secp256k1 key_generation unknown", "6 SSH key_establishment unknown"}},
		{"another meaning", usingAll("Microsoft.AspNetCore.Builder", "app.UseHttpsRedirection();", "var UseHttps = true;", "// options.UseHttps();"), nil},
		{"its own extension", "static class B {\n  static void UseHttps(this X x) { }\n}\n", nil},
	})
}

func TestWholeCSharpNames(t *testing.T) {
	checkNames(t, "Input.cs", []boundCase{
		{"curves", usingAll(dotnet+" Org.BouncyCastle.Asn1.X9", "ECCurve.CreateFromFriendlyName(\"secp256k1\");", "ECNamedCurveTable.GetByName(\"secp384r1\");"),
			[]string{"3 named ECC secp256k1 unknown", "4 named ECC P-384 unknown"}},
	})
}
