using System.Security.Cryptography;

namespace SeedShop.Payments;

/// <summary>The signature in the header of calls between the shop and its payment provider.</summary>
public static class WebhookSignature
{
    public const string Header = "X-Payment-Signature";

    public static string Compute(string algorithm, byte[] key, byte[] body)
    {
        var mac = algorithm switch
        {
            "sha256" => HMACSHA256.HashData(key, body),
            "sha512" => HMACSHA512.HashData(key, body),
            _ => throw new NotSupportedException($"No signature with {algorithm}."),
        };
        return $"{algorithm}={Convert.ToHexString(mac).ToLowerInvariant()}";
    }

    /// <summary>Checks a call that the provider made to us.</summary>
    public static bool IsValid(string? header, byte[] key, byte[] body)
    {
        if (string.IsNullOrEmpty(header))
        {
            return false;
        }

        var want = Convert.FromHexString(header[(header.IndexOf('=') + 1)..]);
        var got = Convert.FromHexString(Compute("sha256", key, body)["sha256=".Length..]);
        return CryptographicOperations.FixedTimeEquals(got, want);
    }
}
