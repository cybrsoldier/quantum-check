using System.Security.Cryptography;
using System.Text;

namespace Northbank.Security;

internal static class KeyTools
{
    /// <summary>Makes a key for one purpose out of the master key.</summary>
    public static byte[] Expand(byte[] master, string purpose, int length)
    {
        if (master.Length < 32)
        {
            throw new ArgumentException("The master key is too short.", nameof(master));
        }

        return HKDF.DeriveKey(HashAlgorithmName.SHA256, master, length, info: Encoding.UTF8.GetBytes(purpose));
    }

    /// <summary>The short text that people compare on the phone.</summary>
    public static string Fingerprint(byte[] content)
    {
        var digest = SHA256.HashData(content);
        return Convert.ToHexString(digest.AsSpan(0, 8));
    }

    /// <summary>A key for papers that have to hold for decades.</summary>
    public static MLDsa NewArchiveKey(MLDsaAlgorithm algorithm)
    {
        if (!MLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException("This server cannot sign for the archive.");
        }

        return MLDsa.GenerateKey(algorithm);
    }
}
