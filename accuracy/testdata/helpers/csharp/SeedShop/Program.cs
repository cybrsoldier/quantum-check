using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;
using SeedShop.Auth;
using SeedShop.Orders;
using SeedShop.Payments;
using SeedShop.Security;

switch (args)
{
    case ["new-receipt-key", var file]:
        File.WriteAllText(file, KeyFactory.NewRsa().ExportPkcs8PrivateKeyPem());
        return;
    case ["new-mail-key", var file, var bits]:
        File.WriteAllText(file, KeyFactory.NewRsa(int.Parse(bits)).ExportPkcs8PrivateKeyPem());
        return;
}

var builder = WebApplication.CreateBuilder(args);
var settings = builder.Configuration;

builder.Services.AddKeyedSingleton<ITokenService>("customers", (_, _) => new TokenService(
    KeyFactory.SharedKey(settings["Tokens:CustomerKey"]),
    SecurityAlgorithms.HmacSha256,
    TimeSpan.FromHours(8)));
builder.Services.AddKeyedSingleton<ITokenService>("growers", (_, _) => new TokenService(
    KeyFactory.NewTokenKey(2048),
    SecurityAlgorithms.RsaSha256,
    TimeSpan.FromMinutes(15)));
builder.Services.AddSingleton(_ => new ReceiptService(settings["Receipts:KeyFile"] ?? "receipts.pem"));

var certificate = new X509Certificate2(settings["Payments:Certificate"]!, settings["Payments:CertificatePassword"]);
builder.Services
    .AddHttpClient<GatewayClient>(http => http.BaseAddress = new Uri("https://pay.example.net/v2/"))
    .ConfigurePrimaryHttpMessageHandler(() => GatewayClient.CreateHandler(SslProtocols.Tls13, certificate));
builder.Services
    .AddHttpClient("parcels", http => http.BaseAddress = new Uri("https://parcels.example.org/"))
    .ConfigurePrimaryHttpMessageHandler(() => GatewayClient.CreateHandler(SslProtocols.Tls12 | SslProtocols.Tls13));

var app = builder.Build();

app.MapPost("/login/grower", (string name, [FromKeyedServices("growers")] ITokenService tokens) =>
    tokens.Issue(name, "grower"));
app.MapPost("/login/customer", (string email, [FromKeyedServices("customers")] ITokenService tokens) =>
    tokens.Issue(email, "customer"));
app.MapGet("/me", (HttpRequest request, [FromKeyedServices("customers")] ITokenService tokens) =>
    tokens.Read(request.Cookies["seeds"] ?? "")?.Identity?.Name);
app.MapGet("/growers/me", (HttpRequest request, [FromKeyedServices("growers")] ITokenService tokens) =>
    tokens.Read(request.Headers.Authorization.ToString().Replace("Bearer ", ""))?.Identity?.Name);

app.MapPost("/orders", async (Order order, ReceiptService receipts, GatewayClient gateway, CancellationToken ct) =>
{
    var paid = await gateway.ChargeAsync(new Charge(order.Number, order.Total, "EUR", "Seeds"), ct);
    return paid ? Results.Ok(receipts.Create(order)) : Results.StatusCode(StatusCodes.Status402PaymentRequired);
});

app.MapPost("/payments/events", async (HttpRequest request) =>
{
    using var body = new MemoryStream();
    await request.Body.CopyToAsync(body);
    var key = Convert.FromBase64String(settings["Payments:SharedKey"] ?? "");
    var valid = WebhookSignature.IsValid(request.Headers[WebhookSignature.Header], key, body.ToArray());
    return valid ? Results.Accepted() : Results.Unauthorized();
});

app.Run();
