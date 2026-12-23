using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SeedShop.Security;

namespace SeedShop.Orders;

public sealed record OrderLine(string Seed, int Packets, decimal Price);

public sealed record Order(string Number, string Email, IReadOnlyList<OrderLine> Lines)
{
    public decimal Total => Lines.Sum(line => line.Packets * line.Price);
}

public sealed record Receipt(string Text, string Signature);

public sealed class ReceiptService(string keyFile) : IDisposable
{
    private readonly RSA _key = KeyFactory.FromPemFile(keyFile);

    public Receipt Create(Order order)
    {
        var text = new StringBuilder("Order ").AppendLine(order.Number);
        foreach (var line in order.Lines)
        {
            text.Append(line.Packets).Append(" x ").AppendLine(line.Seed);
        }

        text.Append("Total ").Append(order.Total.ToString("F2", CultureInfo.InvariantCulture));
        var signature = _key.SignData(
            Encoding.UTF8.GetBytes(text.ToString()),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        return new Receipt(text.ToString(), Convert.ToBase64String(signature));
    }

    public void Dispose() => _key.Dispose();
}
