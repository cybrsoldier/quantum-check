using System.Security.Cryptography;
using ClinicDesk.Accounts;
using ClinicDesk.Infrastructure.Security;
using Xunit;

namespace ClinicDesk.Tests;

public class PasswordServiceTests
{
    private readonly PasswordService _service = new();

    [Fact]
    public void Hash_can_be_checked()
    {
        var word = NewWord();

        Assert.Equal(PasswordResult.Right, _service.Check(word, _service.Hash(word)));
        Assert.Equal(PasswordResult.Wrong, _service.Check(word + "x", _service.Hash(word)));
    }

    [Fact]
    public void Old_accounts_still_work()
    {
        var word = NewWord();

        Assert.Equal(PasswordResult.RightButOld, _service.Check(word, StoredByFirstVersion(word)));
    }

    [Theory]
    [InlineData(128)]
    [InlineData(192)]
    public void Vault_reads_what_it_wrote(int keySize)
    {
        var vault = new RecordVault(new byte[32], new VaultOptions { Purpose = "test", KeySize = keySize });

        Assert.Equal(new byte[] { 1, 2, 3 }, vault.Decrypt(vault.Encrypt([1, 2, 3])));
    }

    private static string NewWord() => Guid.NewGuid().ToString("N");

    private static string StoredByFirstVersion(string word)
    {
        var salt = new byte[16];
        using var stretch = new Rfc2898DeriveBytes(word, salt, 10_000, HashAlgorithmName.SHA1);
        return $"v1.{Convert.ToBase64String(salt)}.{Convert.ToBase64String(stretch.GetBytes(32))}";
    }
}
