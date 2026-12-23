using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace SeedShop.Payments;

public sealed record Charge(string OrderNumber, decimal Amount, string Currency, string Description);

public sealed class GatewayClient
{
    private readonly HttpClient _http;
    private readonly byte[] _key;

    public GatewayClient(HttpClient http, IConfiguration configuration)
    {
        _http = http;
        _key = Convert.FromBase64String(configuration["Payments:SharedKey"] ?? "");
    }

    /// <summary>The connection for a partner. Partners differ in what their side can do.</summary>
    public static SocketsHttpHandler CreateHandler(SslProtocols protocols, X509Certificate2? certificate = null)
    {
        var options = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = protocols,
        };
        if (certificate is not null)
        {
            options.ClientCertificates = [certificate];
        }

        return new SocketsHttpHandler
        {
            SslOptions = options,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        };
    }

    public async Task<bool> ChargeAsync(Charge charge, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(charge);
        using var request = new HttpRequestMessage(HttpMethod.Post, "charges")
        {
            Content = new ByteArrayContent(body),
        };
        request.Headers.Add(WebhookSignature.Header, WebhookSignature.Compute("sha512", _key, body));
        using var response = await _http.SendAsync(request, ct);
        return response.IsSuccessStatusCode;
    }
}
