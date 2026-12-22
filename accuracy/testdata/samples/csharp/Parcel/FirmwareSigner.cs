using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Parcel.Scanners;

/// <summary>Prepares the updates for the hand scanners of the drivers.</summary>
public sealed class FirmwareSigner : IDisposable
{
    private readonly AsymmetricAlgorithm _current;
    private readonly IDisposable? _next;

    public FirmwareSigner()
    {
        _current = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        if (MLDsa.IsSupported)
        {
            _next = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        }
    }

    public IEnumerable<byte[]> Sign(byte[] image)
    {
        yield return ((ECDsa)_current).SignData(image, HashAlgorithmName.SHA384);
        if (_next is not null)
        {
            yield return ((MLDsa)_next).SignData(image);
        }
    }

    public X509Certificate2 CreateTestCertificate()
    {
        var request = new CertificateRequest("CN=scanners.example.com", (ECDsa)_current, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var today = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(today, today.AddDays(30));
    }

    /// <summary>Every scanner gets its own download.</summary>
    public static (byte[] Key, byte[] Message) KeyForScanner(byte[] scannerKey, string serialNumber)
    {
        using var scanner = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, scannerKey);
        scanner.Encapsulate(out var message, out var secret);
        var info = Encoding.UTF8.GetBytes(serialNumber);
        return (HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, info: info), message);
    }

    public void Dispose()
    {
        _current.Dispose();
        _next?.Dispose();
    }
}
