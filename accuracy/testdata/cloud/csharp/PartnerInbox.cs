using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using static Google.Cloud.Kms.V1.CryptoKey.Types;
using static Google.Cloud.Kms.V1.CryptoKeyVersion.Types;

namespace Northquay.Partners;

/// <summary>Receives messages that partners encrypt for us.</summary>
public class PartnerInbox
{
    private readonly KeyManagementServiceClient _client;
    private readonly KeyRingName _ring;

    public PartnerInbox(KeyManagementServiceClient client, KeyRingName ring)
    {
        _client = client;
        _ring = ring;
    }

    public async Task<CryptoKey> CreateInboxKeyAsync(string partner)
    {
        var key = new CryptoKey
        {
            Purpose = CryptoKeyPurpose.KeyEncapsulation,
            VersionTemplate = new CryptoKeyVersionTemplate { Algorithm = CryptoKeyVersionAlgorithm.MlKem768 },
        };
        return await _client.CreateCryptoKeyAsync(_ring, $"inbox-{partner}", key);
    }

    public async Task<CryptoKey> CreateReceiptKeyAsync(string partner) =>
        await _client.CreateCryptoKeyAsync(new CreateCryptoKeyRequest
        {
            ParentAsKeyRingName = _ring,
            CryptoKeyId = $"receipt-{partner}",
            CryptoKey = new CryptoKey
            {
                Purpose = CryptoKeyPurpose.AsymmetricSign,
                VersionTemplate = new CryptoKeyVersionTemplate
                {
                    ProtectionLevel = ProtectionLevel.Hsm,
                    Algorithm = CryptoKeyVersionAlgorithm.EcSignP384Sha384,
                },
            },
        });

    public async Task<byte[]> PublicKeyAsync(CryptoKeyVersionName version)
    {
        var publicKey = await _client.GetPublicKeyAsync(new GetPublicKeyRequest
        {
            CryptoKeyVersionName = version,
            PublicKeyFormat = PublicKey.Types.PublicKeyFormat.NistPqc,
        });
        return publicKey.PublicKey_.Data.ToByteArray();
    }

    public async Task<string> OpenAsync(CryptoKeyVersionName version, PartnerMessage message)
    {
        var response = await _client.DecapsulateAsync(new DecapsulateRequest
        {
            CryptoKeyVersionName = version,
            Ciphertext = ByteString.CopyFrom(message.Encapsulated),
        });
        var info = Encoding.UTF8.GetBytes("partner-inbox");
        byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA256, response.SharedSecret.ToByteArray(), 32, info: info);

        var plaintext = new byte[message.Body.Length];
        using var aes = new AesGcm(key, tagSizeInBytes: 16);
        aes.Decrypt(message.Nonce, message.Body, message.Tag, plaintext);
        return Encoding.UTF8.GetString(plaintext);
    }

    public async Task<ByteString> SignReceiptAsync(CryptoKeyVersionName version, byte[] receipt)
    {
        var digest = new Digest { Sha384 = ByteString.CopyFrom(SHA384.HashData(receipt)) };
        var response = await _client.AsymmetricSignAsync(version, digest);
        return response.Signature;
    }
}

public record PartnerMessage(byte[] Encapsulated, byte[] Nonce, byte[] Body, byte[] Tag);
