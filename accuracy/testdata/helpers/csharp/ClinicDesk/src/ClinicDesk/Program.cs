using System.Collections.Concurrent;
using ClinicDesk.Accounts;
using ClinicDesk.Infrastructure.Security;
using ClinicDesk.Patients;

var builder = WebApplication.CreateBuilder(args);
var master = Convert.FromBase64String(builder.Configuration["Clinic:MasterKey"] ?? "");

builder.Services.Configure<LabOptions>(builder.Configuration.GetSection("Lab"));
builder.Services.AddSingleton<IPasswordService, PasswordService>();
builder.Services.AddKeyedSingleton<IRecordVault>("records", (_, _) =>
    new RecordVault(master, new VaultOptions { Purpose = "records" }));
builder.Services.AddKeyedSingleton<IRecordVault>("images", (_, _) =>
    new RecordVault(master, new VaultOptions { Purpose = "images", KeySize = 128 }));
builder.Services.AddScoped<PatientFiles>();

var app = builder.Build();
var seen = new HashSet<string>();
var staff = new ConcurrentDictionary<string, string>();

app.MapPost("/patients/{clinic}/{number:int}/results",
    async (string clinic, int number, LabResult[] results, PatientFiles files) =>
    {
        await files.SaveResultsAsync(new PatientKey(clinic, number), results);
        return Results.NoContent();
    });

app.MapPost("/laboratory", async (HttpRequest request, PatientFiles files) =>
{
    var message = await new StreamReader(request.Body).ReadToEndAsync();
    return files.IsWhole(message, request.Headers["X-Checksum"].ToString()) ? Results.Accepted() : Results.BadRequest();
});

app.MapPost("/letters", async (HttpRequest request, CancellationToken ct) =>
{
    var digest = await Hashing.OfAsync(request.Body, ct);
    return seen.Add(digest) ? Results.Ok(digest) : Results.Conflict("This letter is here already.");
});

app.MapPost("/staff/{name}", (string name, string password, IPasswordService passwords) =>
    staff.TryAdd(name, passwords.Hash(password)) ? Results.NoContent() : Results.Conflict());

app.MapPost("/staff/{name}/login", (string name, string password, IPasswordService passwords) =>
    staff.TryGetValue(name, out var stored) && passwords.Check(password, stored) != PasswordResult.Wrong
        ? Results.Ok()
        : Results.Unauthorized());

app.Run();
