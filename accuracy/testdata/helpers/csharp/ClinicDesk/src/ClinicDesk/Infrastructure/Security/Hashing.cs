using System.Security.Cryptography;
using System.Text;

namespace ClinicDesk.Infrastructure.Security;

public static class Hashing
{
    /// <summary>
    /// The digest of a text in small letters. Laboratories that have their own idea of a
    /// digest pass the algorithm.
    /// </summary>
    public static string Of(string text, HashAlgorithmName? algorithm = null)
    {
        using var hash = IncrementalHash.CreateHash(algorithm ?? HashAlgorithmName.SHA256);
        foreach (var line in text.Split('\n'))
        {
            hash.AppendData(Encoding.UTF8.GetBytes(line.TrimEnd('\r')));
        }

        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    /// <summary>The digest of an upload, without keeping the upload in memory.</summary>
    public static async Task<string> OfAsync(Stream upload, CancellationToken ct = default)
    {
        var digest = await SHA256.HashDataAsync(upload, ct);
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}
