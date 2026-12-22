using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Parcel.Couriers;

public sealed class CourierLinks
{
    private readonly X509Certificate2 _identity;

    public CourierLinks(string certificatePath, string? password)
    {
        _identity = X509CertificateLoader.LoadPkcs12FromFile(certificatePath, password);
    }

    public HttpClient CreateTrackingClient()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CipherSuitesPolicy = new CipherSuitesPolicy([TlsCipherSuite.TLS_AES_256_GCM_SHA384]),
                LocalCertificateSelectionCallback = (_, _, _, _, _) => _identity,
            },
        };
        return new HttpClient(handler) { BaseAddress = new Uri("https://tracking.example.com/") };
    }

    /// <summary>The label printers in the depots get no updates any more.</summary>
    public static async Task PrintAsync(string host, ReadOnlyMemory<byte> label)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, 9443);
        await using var stream = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
        await stream.AuthenticateAsClientAsync(host, null, SslProtocols.Tls11, checkCertificateRevocation: false);
        await stream.WriteAsync(label);
    }

    /// <summary>Still called by the old invoice job, which uses WebRequest.</summary>
    public static void PrepareInvoiceJob()
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.DefaultConnectionLimit = 8;
    }
}
