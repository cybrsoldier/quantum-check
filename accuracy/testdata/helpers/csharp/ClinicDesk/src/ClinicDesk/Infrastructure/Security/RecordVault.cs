using System.Security.Cryptography;
using System.Text;

namespace ClinicDesk.Infrastructure.Security;

public interface IRecordVault
{
    byte[] Encrypt(byte[] record);

    byte[] Decrypt(byte[] stored);
}

public sealed class VaultOptions
{
    /// <summary>Two vaults with different purposes cannot read each other.</summary>
    public required string Purpose { get; init; }

    /// <summary>In bits.</summary>
    public int KeySize { get; init; } = 256;
}

public sealed class RecordVault : IRecordVault
{
    private const int IvSize = 16;
    private const int TagSize = 32;

    private readonly byte[] _key;
    private readonly byte[] _tagKey;

    public RecordVault(byte[] master, VaultOptions options)
    {
        _key = Derive(master, options.Purpose + "/data", options.KeySize / 8);
        _tagKey = Derive(master, options.Purpose + "/tag", TagSize);
    }

    public byte[] Encrypt(byte[] record)
    {
        using var aes = Aes.Create();
        aes.Key = _key;
        byte[] body = [.. aes.IV, .. aes.EncryptCbc(record, aes.IV)];
        return [.. body, .. HMACSHA256.HashData(_tagKey, body)];
    }

    public byte[] Decrypt(byte[] stored)
    {
        var body = stored.AsSpan(0, stored.Length - TagSize);
        var tag = HMACSHA256.HashData(_tagKey, body);
        if (!CryptographicOperations.FixedTimeEquals(tag, stored.AsSpan(body.Length)))
        {
            throw new InvalidDataException("The record was changed or belongs to another vault.");
        }

        using var aes = Aes.Create();
        aes.Key = _key;
        return aes.DecryptCbc(body[IvSize..], body[..IvSize]);
    }

    private static byte[] Derive(byte[] master, string info, int length) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, master, length, info: Encoding.UTF8.GetBytes(info));
}
