using System.Security.Cryptography;
using System.Text;

namespace Northbank.Security;

/// <summary>Keeps single columns unreadable for people who can see the database.</summary>
public interface IFieldProtector
{
    string Protect(string value, string column);

    string Unprotect(string stored, string column);
}

public sealed class FieldProtector : IFieldProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly byte[] _key;

    public FieldProtector(byte[] master)
    {
        _key = KeyTools.Expand(master, "columns", 32);
    }

    public string Protect(string value, string column)
    {
        var plain = Encoding.UTF8.GetBytes(value);
        var stored = new byte[NonceSize + TagSize + plain.Length];
        var nonce = stored.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);

        using var cipher = new AesGcm(_key, TagSize);
        cipher.Encrypt(
            nonce,
            plain,
            stored.AsSpan(NonceSize + TagSize),
            stored.AsSpan(NonceSize, TagSize),
            Encoding.UTF8.GetBytes(column));
        return Convert.ToBase64String(stored);
    }

    public string Unprotect(string stored, string column)
    {
        var bytes = Convert.FromBase64String(stored).AsSpan();
        var plain = new byte[bytes.Length - NonceSize - TagSize];

        using var cipher = new AesGcm(_key, TagSize);
        cipher.Decrypt(
            bytes[..NonceSize],
            bytes[(NonceSize + TagSize)..],
            bytes.Slice(NonceSize, TagSize),
            plain,
            Encoding.UTF8.GetBytes(column));
        return Encoding.UTF8.GetString(plain);
    }
}
