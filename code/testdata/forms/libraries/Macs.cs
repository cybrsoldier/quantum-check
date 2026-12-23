using System.Security.Cryptography;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Parameters;
class B { void F() {
  MacUtilities.GetMac("AESCMAC");
  MacUtilities.GetMac("AES/CMAC");
  MacUtilities.GetMac("POLY1305");
  MacUtilities.GetMac("DESEDEMAC");
  MacUtilities.GetMac("HMAC-SHA256");
  MacUtilities.GetMac("HMACSHA1");
  MacUtilities.GetMac(name);
  HashAlgorithm.Create("System.Security.Cryptography.SHA256");
  HashAlgorithm.Create("MD5");
  SymmetricAlgorithm.Create("DES");
  SymmetricAlgorithm.Create("AES");
  SymmetricAlgorithm.Create(name);
  IncrementalHash.CreateHMAC(name, k);
  new Ed448PrivateKeyParameters(b, 0);
} }
