using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;

namespace Clinic.Exports;

/// <summary>Prepares the monthly export for the health insurer. The insurer decides on the methods.</summary>
public sealed class ExportPackage
{
    private readonly IConfiguration _settings;

    public ExportPackage(IConfiguration settings)
    {
        _settings = settings.GetSection("Export");
    }

    public async Task<string> FingerprintAsync(IEnumerable<string> files)
    {
        var name = new HashAlgorithmName(_settings["Hash"]);
        using var fingerprint = IncrementalHash.CreateHash(name);
        foreach (var file in files.Order(StringComparer.Ordinal))
        {
            fingerprint.AppendData(await File.ReadAllBytesAsync(file));
        }

        return Convert.ToBase64String(fingerprint.GetHashAndReset());
    }

    public byte[] Sign(byte[] index, string pem)
    {
        using var key = OpenKey(_settings["KeyType"]);
        key.ImportFromPem(pem);
        return key switch
        {
            RSA rsa => rsa.SignData(index, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => ecdsa.SignData(index, HashAlgorithmName.SHA512),
            _ => throw new NotSupportedException($"No export with {key.GetType().Name}"),
        };
    }

    public HttpClient CreateUploadClient()
    {
        var handler = new HttpClientHandler
        {
            SslProtocols = Enum.Parse<SslProtocols>(_settings["TlsVersion"] ?? "None"),
        };
        return new HttpClient(handler) { BaseAddress = new Uri("https://insurer.example.net/upload/") };
    }

    private static AsymmetricAlgorithm OpenKey(string? keyType) => keyType switch
    {
        "RSA" => RSA.Create(),
        "EC" => ECDsa.Create(),
        _ => throw new ArgumentException("Unknown key type in the export settings", nameof(keyType)),
    };
}
