using System.Globalization;
using System.Text;
using Northbank.Security;

namespace Northbank.Payments;

public sealed record Payment(Guid Id, string FromIban, string ToIban, decimal Amount, string Description);

public sealed record StoredPayment(Guid Id, string FromIban, string ToIban, decimal Amount, byte[] Seal);

public interface IPaymentStore
{
    Task SaveAsync(StoredPayment payment, CancellationToken ct);

    Task<StoredPayment?> FindAsync(Guid id, CancellationToken ct);
}

public static class Money
{
    /// <summary>Minus one for money that leaves the account, one for money that comes in.</summary>
    public static int Sign(decimal amount) => amount < 0 ? -1 : 1;

    public static decimal Round(decimal amount) => Math.Round(amount, 2, MidpointRounding.ToEven);
}

public sealed class PaymentService
{
    private readonly IPaymentStore _store;
    private readonly IFieldProtector _fields;
    private readonly IStatementSigner _signer;

    public PaymentService(
        IPaymentStore store,
        IFieldProtector fields,
        [FromKeyedServices("corporate")] IStatementSigner signer)
    {
        _store = store;
        _fields = fields;
        _signer = signer;
    }

    public async Task<Guid> SubmitAsync(Payment payment, CancellationToken ct)
    {
        if (Money.Sign(payment.Amount) < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(payment), "A payment has to be above zero.");
        }

        var amount = Money.Round(payment.Amount);
        var stored = new StoredPayment(
            payment.Id,
            _fields.Protect(payment.FromIban, "from_iban"),
            _fields.Protect(payment.ToIban, "to_iban"),
            amount,
            _signer.Sign(OrderText(payment.Id, amount)));
        await _store.SaveAsync(stored, ct);
        return payment.Id;
    }

    public async Task<string?> ReceiverAsync(Guid id, CancellationToken ct)
    {
        var payment = await _store.FindAsync(id, ct);
        if (payment is null || !_signer.Verify(OrderText(payment.Id, payment.Amount), payment.Seal))
        {
            return null;
        }

        return _fields.Unprotect(payment.ToIban, "to_iban");
    }

    private static byte[] OrderText(Guid id, decimal amount) =>
        Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture, $"{id:N}|{amount:F2}"));
}
