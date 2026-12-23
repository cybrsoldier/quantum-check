using System.Security.Cryptography;
using Dapper;
using Npgsql;
using Northbank.Payments;
using Northbank.Security;
using Northbank.Statements;

var builder = WebApplication.CreateBuilder(args);

var master = Convert.FromBase64String(
    builder.Configuration["Northbank:MasterKey"]
    ?? throw new InvalidOperationException("Northbank:MasterKey is not set."));

builder.Services.AddSingleton<IFieldProtector>(_ => new FieldProtector(master));
builder.Services.AddKeyedSingleton<IStatementSigner>(
    "retail",
    (_, _) => new StatementSigner("retail-2026", ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256));
builder.Services.AddKeyedSingleton<IStatementSigner>(
    "corporate",
    (_, _) => new StatementSigner("corporate-2026", ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384));
builder.Services.AddSingleton<StatementExporter>();
builder.Services.AddSingleton(NpgsqlDataSource.Create(builder.Configuration.GetConnectionString("Payments") ?? ""));
builder.Services.AddScoped<IPaymentStore, PostgresPaymentStore>();
builder.Services.AddScoped<PaymentService>();

var app = builder.Build();

app.UseHttpsRedirection();
app.MapPost("/payments", async (Payment payment, PaymentService payments, CancellationToken ct) =>
    Results.Accepted($"/payments/{await payments.SubmitAsync(payment, ct)}"));
app.MapGet("/payments/{id:guid}/receiver", async (Guid id, PaymentService payments, CancellationToken ct) =>
    await payments.ReceiverAsync(id, ct) is { } iban ? Results.Ok(iban) : Results.NotFound());
app.MapPost("/accounts/{account}/statement", (string account, StatementLine[] lines, StatementExporter exporter) =>
    exporter.Export(account, lines));
app.MapPost("/statements/check", (ExportedStatement statement, StatementExporter exporter) =>
    Results.Ok(new { ours = exporter.IsOurs(statement) }));

app.Run();

internal sealed class PostgresPaymentStore(NpgsqlDataSource database) : IPaymentStore
{
    public async Task SaveAsync(StoredPayment payment, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        await connection.ExecuteAsync(
            "insert into payments (id, from_iban, to_iban, amount, seal) values (@Id, @FromIban, @ToIban, @Amount, @Seal)",
            payment);
    }

    public async Task<StoredPayment?> FindAsync(Guid id, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        return await connection.QuerySingleOrDefaultAsync<StoredPayment>(
            "select id, from_iban, to_iban, amount, seal from payments where id = @id",
            new { id });
    }
}
