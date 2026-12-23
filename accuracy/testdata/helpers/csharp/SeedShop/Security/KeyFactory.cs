using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace SeedShop.Security;

public static class KeyFactory
{
    private const int DefaultBits = 3072;

    public static RSA NewRsa(int bits = DefaultBits)
    {
        if (bits < 2048)
        {
            throw new ArgumentOutOfRangeException(nameof(bits), "The key is too short.");
        }

        return RSA.Create(bits);
    }

    /// <summary>A key that lives as long as this process does.</summary>
    public static SecurityKey NewTokenKey(int bits)
    {
        var rsa = NewRsa(bits);
        return new RsaSecurityKey(rsa) { KeyId = Guid.NewGuid().ToString("N") };
    }

    public static SecurityKey SharedKey(string? base64)
    {
        if (string.IsNullOrEmpty(base64))
        {
            throw new InvalidOperationException("The shared key is not set.");
        }

        return new SymmetricSecurityKey(Convert.FromBase64String(base64));
    }

    public static RSA FromPemFile(string path)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(path));
        return rsa;
    }
}
