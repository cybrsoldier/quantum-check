using System.Security.Cryptography;
using System.Text;

namespace BookShop.Payments;

/// <summary>Keeps the codes of sold gift cards unreadable in the order database.</summary>
public sealed class GiftCardCipher
{
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int Rounds = 600_000;

    private readonly byte[] _key;

    public GiftCardCipher(string passphrase, byte[] salt)
    {
        _key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Rounds, HashAlgorithmName.SHA256, 32);
    }

    public byte[] Seal(string cardCode, int orderNumber)
    {
        var plain = Encoding.ASCII.GetBytes(cardCode);
        var output = new byte[NonceLength + TagLength + plain.Length];
        var nonce = output.AsSpan(0, NonceLength);
        var tag = output.AsSpan(NonceLength, TagLength);
        RandomNumberGenerator.Fill(nonce);

        using var aes = new AesGcm(_key, TagLength);
        aes.Encrypt(nonce, plain, output.AsSpan(NonceLength + TagLength), tag, BitConverter.GetBytes(orderNumber));
        return output;
    }

    /// <summary>Lets the shop find a card again without opening every row.</summary>
    public string LookupValue(string cardCode)
    {
        var value = HMACSHA256.HashData(_key, Encoding.ASCII.GetBytes(cardCode));
        return Convert.ToHexString(value);
    }

    public static string Describe(string cardCode) => $"Card ending in {cardCode[^4..]}";
}
