using System.Security.Cryptography;

namespace Northbank.Security;

/// <summary>Signs documents that customers show to somebody else.</summary>
public interface IStatementSigner
{
    string KeyId { get; }

    byte[] Sign(byte[] document);

    bool Verify(byte[] document, byte[] signature);
}

public sealed class StatementSigner : IStatementSigner, IDisposable
{
    private readonly ECDsa _key;
    private readonly HashAlgorithmName _hash;

    public StatementSigner(string keyId, ECCurve curve, HashAlgorithmName hash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        KeyId = keyId;
        _key = ECDsa.Create(curve);
        _hash = hash;
    }

    public string KeyId { get; }

    public byte[] Sign(byte[] document) => _key.SignData(document, _hash);

    public bool Verify(byte[] document, byte[] signature)
    {
        if (signature.Length == 0)
        {
            return false;
        }

        return _key.VerifyData(document, signature, _hash);
    }

    public void Dispose() => _key.Dispose();
}
