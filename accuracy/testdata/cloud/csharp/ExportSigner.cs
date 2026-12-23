using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.Extensions.Options;

namespace Northquay.Exports;

public sealed class ExportOptions
{
    public string KeyAlias { get; set; } = "alias/customs-exports";
    public string? ArchiveKeySpec { get; set; }
}

public sealed class ExportSigner
{
    private readonly IAmazonKeyManagementService _kms;
    private readonly ExportOptions _options;

    public ExportSigner(IAmazonKeyManagementService kms, IOptions<ExportOptions> options)
    {
        _kms = kms;
        _options = options.Value;
    }

    public async Task<string> ProvisionAsync(string policy, CancellationToken ct)
    {
        var request = new CreateKeyRequest();
        request.Description = "Signs customs exports";
        request.KeyUsage = KeyUsageType.SIGN_VERIFY;
        request.KeySpec = KeySpec.ECC_NIST_P521;
        var created = await _kms.CreateKeyAsync(request, ct);

        var keyId = created.KeyMetadata.KeyId;
        await _kms.PutKeyPolicyAsync(keyId, "default", policy, ct);
        await _kms.CreateAliasAsync(_options.KeyAlias, keyId, ct);
        return keyId;
    }

    public async Task<string> ProvisionArchiveKeyAsync(CancellationToken ct)
    {
        var created = await _kms.CreateKeyAsync(new CreateKeyRequest
        {
            Description = "Archive of exports",
            KeySpec = KeySpec.FindValue(_options.ArchiveKeySpec),
            KeyUsage = KeyUsageType.ENCRYPT_DECRYPT,
        }, ct);
        return created.KeyMetadata.Arn;
    }

    public async Task<byte[]> SignAsync(byte[] digest, CancellationToken ct)
    {
        var described = await _kms.DescribeKeyAsync(_options.KeyAlias, ct);
        if (described.KeyMetadata.KeySpec != KeySpec.ECC_NIST_P521)
        {
            throw new InvalidOperationException($"{_options.KeyAlias} is not an ECC_NIST_P521 key");
        }

        var response = await _kms.SignAsync(new SignRequest
        {
            KeyId = _options.KeyAlias,
            Message = new MemoryStream(digest),
            MessageType = MessageType.DIGEST,
            SigningAlgorithm = SigningAlgorithmSpec.ECDSA_SHA_512,
        }, ct);
        return response.Signature.ToArray();
    }

    public async Task<bool> VerifyAsync(byte[] digest, byte[] signature, CancellationToken ct)
    {
        var request = new VerifyRequest { KeyId = _options.KeyAlias, MessageType = MessageType.DIGEST };
        request.SigningAlgorithm = SigningAlgorithmSpec.ECDSA_SHA_512;
        request.Message = new MemoryStream(digest);
        request.Signature = new MemoryStream(signature);
        var response = await _kms.VerifyAsync(request, ct);
        return response.SignatureValid == true;
    }

    public Task<GenerateDataKeyPairWithoutPlaintextResponse> NewDeviceKeyAsync(string wrappingKey, CancellationToken ct) =>
        _kms.GenerateDataKeyPairWithoutPlaintextAsync(new GenerateDataKeyPairWithoutPlaintextRequest
        {
            KeyId = wrappingKey,
            KeyPairSpec = DataKeyPairSpec.ECC_NIST_P256,
        }, ct);
}
