using System; using System.Collections.Generic; using System.Security.Cryptography; using System.Threading.Tasks;
namespace Acme.Billing;
public class Keys {
  readonly RSA _own = RSA.Create(2048);
  public byte[] Sign(byte[] d) => _own.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
  public byte[] Old(byte[] d) { using var h = MD5.Create(); return h.ComputeHash(d); }
  public byte[] Hash(byte[] d) => SHA256.HashData(d);
  public ECDsa Curve() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
  public byte[] Lock(byte[] k, byte[] n, byte[] d) { var t = new byte[16]; var c = new byte[d.Length]; using var a = new AesGcm(k, 16); a.Encrypt(n, d, c, t); return c; }
  public byte[] Cbc(byte[] k, byte[] d) { using var a = Aes.Create(); a.KeySize = 256; a.Mode = CipherMode.CBC; using var e = a.CreateEncryptor(k, a.IV); return e.TransformFinalBlock(d, 0, d.Length); }
  public async Task<byte[]> Later(System.IO.Stream s) { await Task.Delay(1); var x = await SHA1.HashDataAsync(s); return x; }
  public MLKem New() => MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
  public byte[] Derive(string p, byte[] s) => Rfc2898DeriveBytes.Pbkdf2(p, s, 600000, HashAlgorithmName.SHA512, 32);
  public TripleDES Weak(bool x) { return x ? TripleDES.Create() : null; }
  static class Inner { public static DSA D() => DSA.Create(1024); }
}
