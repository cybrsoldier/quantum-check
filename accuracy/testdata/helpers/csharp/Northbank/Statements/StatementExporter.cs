using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Northbank.Payments;
using Northbank.Security;

namespace Northbank.Statements;

public sealed record StatementLine(DateOnly Day, string Text, decimal Amount);

public sealed record ExportedStatement(string Content, string KeyId, string Signature, string Fingerprint, string ArchiveSignature);

public sealed class StatementExporter : IDisposable
{
    private readonly IStatementSigner _signer;
    private readonly MLDsa _archive = KeyTools.NewArchiveKey(MLDsaAlgorithm.MLDsa65);

    public StatementExporter([FromKeyedServices("retail")] IStatementSigner signer)
    {
        _signer = signer;
    }

    public ExportedStatement Export(string account, IReadOnlyList<StatementLine> lines)
    {
        var text = new StringBuilder().AppendLine(account);
        foreach (var line in lines)
        {
            var mark = Money.Sign(line.Amount) < 0 ? "D" : "C";
            text.Append(line.Day.ToString("O", CultureInfo.InvariantCulture)).Append(';');
            text.Append(line.Text).Append(';');
            text.Append(Math.Abs(line.Amount).ToString("F2", CultureInfo.InvariantCulture)).AppendLine(mark);
        }

        var content = Encoding.UTF8.GetBytes(text.ToString());
        return new ExportedStatement(
            text.ToString(),
            _signer.KeyId,
            Convert.ToBase64String(_signer.Sign(content)),
            KeyTools.Fingerprint(content),
            Convert.ToBase64String(_archive.SignData(content)));
    }

    /// <summary>For the counter, when somebody brings a statement on paper or on a stick.</summary>
    public bool IsOurs(ExportedStatement statement)
    {
        var content = Encoding.UTF8.GetBytes(statement.Content);
        return _signer.Verify(content, Convert.FromBase64String(statement.Signature))
            && _archive.VerifyData(content, Convert.FromBase64String(statement.ArchiveSignature));
    }

    public void Dispose() => _archive.Dispose();
}
