// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestCertificatePartsInCSharp(t *testing.T) {
	const certificates = "using System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"key identifiers", certificates + "class A { void F() {\n a.Add(new X509SubjectKeyIdentifierExtension(\n   request.PublicKey, critical: false));\n b = new X509SubjectKeyIdentifierExtension(publicKey, X509SubjectKeyIdentifierHashAlgorithm.Sha256, false);\n c = new X509SubjectKeyIdentifierExtension(key.PublicKey, X509SubjectKeyIdentifierHashAlgorithm.CapiSha1, false); } }\n",
			[]string{"4 SHA-1 hash unknown", "6 SHA-256 hash unknown", "7 SHA-1 hash unknown"}},
		{"an identifier that is there", certificates + "class A { object a = new X509SubjectKeyIdentifierExtension(\"0102\", false); object b = new X509SubjectKeyIdentifierExtension(bytes, false); }\n", nil},
		{"files with a key", certificates + "class A { void F() {\n a = cert.Export(X509ContentType.Pfx, password);\n b = Load().Export(X509ContentType.Pkcs12, password);\n c = list.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12, password); } }\n",
			[]string{"4 encryption unknown", "5 encryption unknown", "6 encryption unknown"}},
		{"other files", certificates + "class A { void F() { a = cert.Export(X509ContentType.Cert); b = cert.Export(X509ContentType.Pfx); c = report.Export(Format.Pfx, name); d = report.Export(kind, name); Export(X509ContentType.Pfx, x); } }\n", nil},
		{"a file with a chosen method", certificates + "class A { void F() {\n a = cert.ExportPkcs12(Pkcs12ExportPbeParameters.Pkcs12TripleDesSha1, password);\n b = cert.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);\n c = cert.ExportPkcs12(new PbeParameters(PbeEncryptionAlgorithm.Aes128Cbc, HashAlgorithmName.SHA256, 1), password);\n d = cert.ExportPkcs12(chosen, password); e = cert.ExportPkcs12(a); } }\n",
			[]string{"4 3DES unknown unknown", "5 AES 256 encryption unknown", "5 PBKDF2 key_derivation unknown", "6 AES 128 encryption unknown", "6 PBKDF2 key_derivation unknown", "7 encryption unknown"}},
		{"a key with a password", certificates + "class A { void F() {\n a = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600000);\n b = new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 2000);\n c = new PbeParameters(kind, hash, n); } }\n",
			[]string{"5 3DES unknown unknown", "4 AES 256 encryption unknown", "4 PBKDF2 key_derivation unknown", "6 encryption unknown"}},
	})
}

func TestFunctionsOfWindowsInCSharp(t *testing.T) {
	checkBound(t, "Input.cs", []boundCase{
		{"through a class", "class A { void F() {\n if (!CAPI.CryptProtectData(\n   pDataIn: a, out b)) return;\n ok = Interop.Crypt32.CryptUnprotectData(a, out b);\n return WinTrustMethods.WinVerifyTrust(IntPtr.Zero, ref id, ref data); } }\n",
			[]string{"2 encryption unknown", "4 encryption unknown", "5 signature unknown"}},
		{"in the class that declares it", "class A {\n [DllImport(\"crypt32.dll\")]\n private static extern bool CryptProtectData(ref Blob a, ref Blob b);\n [LibraryImport(\"wintrust.dll\")] internal static partial int WinVerifyTrust(IntPtr a, ref Guid b);\n bool F() {\n  return CryptProtectData(ref a, ref b);\n }\n}\n",
			[]string{"6 encryption unknown"}},
		{"a method of its own", "class A {\n bool CryptProtectData(byte[] a) { return true; }\n bool WinVerifyTrust(string a) => true;\n}\n", nil},
		{"only declared", "interface A {\n byte[] CryptProtectData(byte[] a);\n Task<byte[]> CryptUnprotectMemory(byte[] a);\n unsafe BOOL* CryptSignHash(int a);\n}\ndelegate byte[] CryptSignMessage(byte[] a);\nclass B { Func<int> a = () => CryptProtectMemory(b, 1, 2); }\n", []string{"7 encryption unknown"}},
		{"other functions", "class A { void F() { NativeMethods.CertCloseStore(a, 0); NativeMethods.CryptReleaseContext(a, 0); } }\n", nil},
	})
	checkBound(t, "input.c", []boundCase{
		{"in C", "#include <windows.h>\n#include <wintrust.h>\nvoid f(void) {\n CryptProtectData(&a, L\"x\", NULL, NULL, NULL, 0, &b);\n r = WinVerifyTrust(NULL, &id, &data);\n}\n", []string{"4 encryption unknown", "5 signature unknown"}},
		{"in C without a header", "#include <stdio.h>\nvoid f(void) { CryptProtectData(&a, 0, 0, 0, 0, 0, &b); }\n", nil},
	})
}

func TestTokenProvidersInCSharp(t *testing.T) {
	checkBound(t, "Input.cs", []boundCase{
		{"identity", "class A { void F() {\n builder.AddUserStore<UserStore>()\n  .AddTokenProvider<DataProtectorTokenProvider<User>>(TokenOptions.DefaultProvider)\n  .AddTokenProvider<EmailTokenProvider>(TokenOptions.DefaultEmailProvider);\n services.AddIdentity<User, Role>().AddDefaultTokenProviders(); } }\n",
			[]string{"3 encryption unknown", "5 encryption unknown"}},
		{"a method of its own", "static class A { static IdentityBuilder AddDefaultTokenProviders(this Other builder) { return builder; } }\n", nil},
	})
}

func TestMethodsOfTokensAtEachCall(t *testing.T) {
	checkNames(t, "a.py", []boundCase{
		{"a shared key", "import jwt\na = jwt.encode(p, k, algorithm='HS256')\nb = jwt.decode(t, k, algorithms=['HS256'])\nif alg == 'HS256': pass\n", []string{"2 named HMAC-SHA-256 mac", "3 named HMAC-SHA-256 mac"}},
		{"a constant with a name for a method", "import jwt\nALGORITHM = 'RS256'\na = jwt.encode(p, k, algorithm=ALGORITHM)\n", []string{"2 RSA signature", "3 named RSA signature"}},
		{"a constant with another name", "import jwt\nSIGNING = 'RS256'\na = jwt.encode(p, k, algorithm=SIGNING)\n", []string{"3 RSA signature", "2 named RSA signature"}},
		{"a constant with a shared key", "import jwt\nSIGNING = 'HS512'\na = jwt.encode(p, k, algorithm=SIGNING)\nif alg == SIGNING: pass\n", []string{"2 named HMAC-SHA-512 mac", "3 named HMAC-SHA-512 mac"}},
		{"no library for tokens", "a = encode(p, k, algorithm='HS256')\nb = decode(t, k, algorithms=['HS256'])\n", []string{"1 named HMAC-SHA-256 mac"}},
	})
	checkNames(t, "A.java", []boundCase{
		{"jjwt", "import io.jsonwebtoken.*;\nclass A { void f() {\n Jwts.builder().signWith(key, SignatureAlgorithm.HS256).compact();\n if (alg == SignatureAlgorithm.HS384) return;\n} }\n", []string{"3 HMAC-SHA-256 mac"}},
	})
	checkNames(t, "A.cs", []boundCase{
		{"constants of a class", "using Jose;\nclass A {\n const JweAlgorithm Key = JweAlgorithm.RSA_OAEP_256;\n const JweEncryption Content = JweEncryption.A256GCM;\n object a = JWT.Encode(p, k, Key, Content);\n}\n",
			[]string{"3 RSA unknown", "5 named RSA unknown", "5 AES 256 encryption"}},
	})
	checkNames(t, "a.rs", []boundCase{
		{"once on a line", "use jsonwebtoken::{encode, Algorithm, Header};\nfn f() { let a = encode(&Header::new(Algorithm::HS256), &c, &k); }\n", []string{"2 HMAC-SHA-256 mac"}},
	})
}

// The name of an old method stays in the report when the list has it too.
func TestOldNameBesideTheList(t *testing.T) {
	const text = "import javax.crypto.spec.SecretKeySpec;\nclass A {\n  Object a = new SecretKeySpec(key, \"HmacSHA1\");\n  Object b = new SecretKeySpec(key, \"HmacSHA256\");\n}\n"
	options := Defaults()
	options.ShowPaths = true
	kinds := map[int]string{}
	for _, item := range scanFiles(t, map[string]string{"A.java": text}, options).Observations {
		kinds[item.Line] += item.Algorithm + " " + item.Kind + " "
	}
	if !strings.Contains(kinds[3], "HMAC-SHA-1 "+engine.Named) || kinds[4] != "HMAC-SHA-256 "+engine.Inventory+" " {
		t.Errorf("got %v", kinds)
	}
}
