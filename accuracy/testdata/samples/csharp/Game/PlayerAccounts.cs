using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using PasswordTool = BCrypt.Net.BCrypt;

namespace Game.Accounts;

public sealed class PlayerAccounts
{
    private const int WorkFactor = 12;

    private readonly AsymmetricCipherKeyPair _ticketKeys;

    public PlayerAccounts()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        _ticketKeys = generator.GenerateKeyPair();
    }

    public static string StorePassword(string password) => PasswordTool.HashPassword(password, WorkFactor);

    public static bool CheckPassword(string password, string stored) => PasswordTool.Verify(password, stored);

    /// <summary>A ticket lets a player join one match without another login.</summary>
    public byte[] SignTicket(string playerName, Guid match)
    {
        var ticket = Encoding.UTF8.GetBytes($"{playerName}|{match:N}");
        ISigner signer = new Ed25519Signer();
        signer.Init(true, _ticketKeys.Private);
        signer.BlockUpdate(ticket, 0, ticket.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Two friends talk in a voice channel of their own.</summary>
    public static (byte[] Key, byte[] Answer) OpenVoiceChannel(byte[] friendKey)
    {
        using var own = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var friend = ECDiffieHellman.Create();
        friend.ImportSubjectPublicKeyInfo(friendKey, out _);
        var key = own.DeriveKeyFromHash(friend.PublicKey, HashAlgorithmName.SHA256);
        return (key, own.PublicKey.ExportSubjectPublicKeyInfo());
    }
}
