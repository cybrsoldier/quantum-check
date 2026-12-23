using System.Security.Cryptography;
using System.Text.Json;
using ClinicDesk.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace ClinicDesk.Patients;

public sealed class PatientKey(string clinic, int number) : IEquatable<PatientKey>
{
    public string Clinic { get; } = clinic;

    public int Number { get; } = number;

    public bool Equals(PatientKey? other) => other is not null && Clinic == other.Clinic && Number == other.Number;

    public override bool Equals(object? obj) => Equals(obj as PatientKey);

    public override int GetHashCode() => HashCode.Combine(Clinic, Number);

    public override string ToString() => $"{Clinic}-{Number:D6}";
}

public sealed record LabResult(string Test, string Value, string Description);

public sealed class LabOptions
{
    public string Checksum { get; set; } = "";
}

public sealed class PatientFiles(
    [FromKeyedServices("records")] IRecordVault records,
    [FromKeyedServices("images")] IRecordVault images,
    IOptions<LabOptions> lab,
    IWebHostEnvironment environment)
{
    private readonly string _root = Path.Combine(environment.ContentRootPath, "files");

    public Task SaveResultsAsync(PatientKey patient, IReadOnlyList<LabResult> results) =>
        File.WriteAllBytesAsync(PathOf(patient, "results"), records.Encrypt(JsonSerializer.SerializeToUtf8Bytes(results)));

    public async Task<IReadOnlyList<LabResult>> ReadResultsAsync(PatientKey patient)
    {
        var plain = records.Decrypt(await File.ReadAllBytesAsync(PathOf(patient, "results")));
        return JsonSerializer.Deserialize<List<LabResult>>(plain) ?? [];
    }

    public Task SaveImageAsync(PatientKey patient, string name, byte[] image) =>
        File.WriteAllBytesAsync(PathOf(patient, name), images.Encrypt(image));

    public async Task<byte[]> ReadImageAsync(PatientKey patient, string name) =>
        images.Decrypt(await File.ReadAllBytesAsync(PathOf(patient, name)));

    /// <summary>Tells if a message of the laboratory arrived whole.</summary>
    public bool IsWhole(string message, string sent) =>
        Hashing.Of(message, new HashAlgorithmName(lab.Value.Checksum)) == sent;

    /// <summary>The same for the messages of the old archive.</summary>
    public static bool IsWholeInArchive(string message, string sent) =>
        Hashing.Of(message, HashAlgorithmName.MD5) == sent;

    private string PathOf(PatientKey patient, string name) =>
        Path.Combine(_root, Hashing.Of(patient.ToString()), Hashing.Of(name) + ".bin");
}
