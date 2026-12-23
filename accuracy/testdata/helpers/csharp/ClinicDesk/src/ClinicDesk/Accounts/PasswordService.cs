using System.Security.Cryptography;

namespace ClinicDesk.Accounts;

public enum PasswordResult
{
    Wrong,
    Right,
    RightButOld,
}

public interface IPasswordService
{
    string Hash(string password);

    PasswordResult Check(string password, string stored);
}

public sealed class PasswordService : IPasswordService
{
    private const int SaltSize = 16;
    private const int Rounds = 210_000;

    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Stretch(password, salt, Rounds, HashAlgorithmName.SHA512);
        return $"v2.{Convert.ToBase64String(salt)}.{Convert.ToBase64String(hash)}";
    }

    public PasswordResult Check(string password, string stored)
    {
        // Accounts that came from the practice in Leiden.
        if (stored.StartsWith("$2", StringComparison.Ordinal))
        {
            return BCrypt.Net.BCrypt.Verify(password, stored) ? PasswordResult.RightButOld : PasswordResult.Wrong;
        }

        var parts = stored.Split('.');
        var salt = Convert.FromBase64String(parts[1]);
        var want = Convert.FromBase64String(parts[2]);
        var got = parts[0] == "v1"
            ? Stretch(password, salt, 10_000, HashAlgorithmName.SHA1)
            : Stretch(password, salt, Rounds, HashAlgorithmName.SHA512);
        if (!CryptographicOperations.FixedTimeEquals(got, want))
        {
            return PasswordResult.Wrong;
        }

        return parts[0] == "v1" ? PasswordResult.RightButOld : PasswordResult.Right;
    }

    private static byte[] Stretch(string password, byte[] salt, int rounds, HashAlgorithmName algorithm) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, rounds, algorithm, 32);
}
