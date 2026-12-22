using System.Security.Cryptography;

namespace Game.Saves;

/// <summary>Opens saved games from every release since the first one.</summary>
public sealed class SaveFileReader
{
    private readonly byte[] _oldKey;
    private readonly byte[] _key;

    public SaveFileReader(byte[] oldKey, byte[] key)
    {
        _oldKey = oldKey;
        _key = key;
    }

    public Stream Open(SaveSlot slot)
    {
        var file = File.OpenRead(slot.Path);
        var release = file.ReadByte();
        return release < 3 ? OpenOld(file) : OpenCurrent(file);
    }

    private Stream OpenOld(Stream file)
    {
        var iv = new byte[8];
        file.ReadExactly(iv);
        var provider = new TripleDESCryptoServiceProvider { Mode = CipherMode.CBC };
        return new CryptoStream(file, provider.CreateDecryptor(_oldKey, iv), CryptoStreamMode.Read);
    }

    private Stream OpenCurrent(Stream file)
    {
        var iv = new byte[16];
        file.ReadExactly(iv);
        var cipher = Aes.Create();
        cipher.Key = _key;
        cipher.IV = iv;
        return new CryptoStream(file, cipher.CreateDecryptor(), CryptoStreamMode.Read);
    }

    /// <summary>The score server compares this value before it accepts an upload.</summary>
    public static byte[] UploadCheck(Stream save)
    {
        using var md5 = MD5.Create();
        return md5.ComputeHash(save);
    }

    public static byte[] ReplayId(byte[] replay) => SHA1.HashData(replay);

    public sealed class SaveSlot(string path, int number)
    {
        public string Path { get; } = path;

        public override bool Equals(object? other) => other is SaveSlot slot && slot.Path == Path;

        public override int GetHashCode() => HashCode.Combine(Path, number);
    }
}
