using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Microsoft.Extensions.Logging;

namespace Northquay.Tenants;

public class TenantKeys
{
    private static readonly HashSet<KeyType> Supported = new() { KeyType.Rsa, KeyType.RsaHsm, KeyType.Ec };

    private readonly KeyClient _keys;
    private readonly TokenCredential _credential;
    private readonly ILogger<TenantKeys> _logger;

    public TenantKeys(KeyClient keys, TokenCredential credential, ILogger<TenantKeys> logger)
    {
        _keys = keys;
        _credential = credential;
        _logger = logger;
    }

    public async Task<KeyVaultKey> CreateForTenantAsync(string tenant, bool premium)
    {
        var options = new CreateRsaKeyOptions($"tenant-{tenant}", hardwareProtected: premium)
        {
            KeySize = 2048,
            ExpiresOn = DateTimeOffset.UtcNow.AddYears(1),
        };
        KeyVaultKey key = await _keys.CreateRsaKeyAsync(options);
        _logger.LogInformation("Tenant {Tenant} has a key: {Id}", tenant, key.Id);
        return key;
    }

    public async Task CreateSharedKeysAsync()
    {
        await _keys.CreateKeyAsync("license-files", KeyType.Ec, new CreateKeyOptions { Enabled = true });
        await _keys.CreateEcKeyAsync(new CreateEcKeyOptions("wallet-events") { CurveName = KeyCurveName.P256K });
        await _keys.CreateOctKeyAsync(new CreateOctKeyOptions("tenant-export", hardwareProtected: true)
        {
            KeySize = 256,
        });
    }

    public async Task<byte[]> WrapAsync(string tenant, byte[] contentKey)
    {
        KeyVaultKey key = await _keys.GetKeyAsync($"tenant-{tenant}");
        if (!Supported.Contains(key.KeyType))
        {
            throw new NotSupportedException($"Key type {key.KeyType} of tenant {tenant}");
        }

        var client = new CryptographyClient(key.Id, _credential);
        WrapResult result = await client.WrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, contentKey);
        return result.EncryptedKey;
    }

    public async Task<byte[]> SignLicenseAsync(byte[] license)
    {
        CryptographyClient client = _keys.GetCryptographyClient("license-files");
        byte[] digest = SHA256.HashData(license);
        SignResult result = await client.SignAsync(SignatureAlgorithm.ES256, digest);
        return result.Signature;
    }

    public async Task RenewAsync(string tenant)
    {
        KeyVaultKey renewed = await _keys.RotateKeyAsync($"tenant-{tenant}");
        await foreach (KeyProperties version in _keys.GetPropertiesOfKeyVersionsAsync(renewed.Name))
        {
            if (version.CreatedOn < DateTimeOffset.UtcNow.AddYears(-2) && version.Enabled == true)
            {
                version.Enabled = false;
                await _keys.UpdateKeyPropertiesAsync(version);
            }
        }
    }
}
