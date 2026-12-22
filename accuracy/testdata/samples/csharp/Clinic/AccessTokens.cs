using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Clinic.Access;

public sealed class AccessTokens
{
    private const string Issuer = "https://login.example.org";

    private readonly JsonWebTokenHandler _handler = new();
    private readonly SigningCredentials _credentials;
    private readonly SigningCredentials _kioskCredentials;

    public AccessTokens(string privateKeyPem, byte[] kioskSecret)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(privateKeyPem);
        _credentials = new SigningCredentials(new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSsaPssSha256);

        // The kiosks in the waiting room only ever talk to this server.
        _kioskCredentials = new SigningCredentials(
            new SymmetricSecurityKey(kioskSecret),
            SecurityAlgorithms.HmacSha256);
    }

    public string Issue(string userName, bool fromKiosk)
    {
        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Subject = new ClaimsIdentity([new Claim("name", userName)]),
            Expires = DateTime.UtcNow.AddMinutes(fromKiosk ? 5 : 60),
            SigningCredentials = fromKiosk ? _kioskCredentials : _credentials,
        });
    }

    public async Task<bool> IsValidAsync(string token)
    {
        var result = await _handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidateAudience = false,
            IssuerSigningKeys = [_credentials.Key, _kioskCredentials.Key],
            ValidAlgorithms = [SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.HmacSha256],
        });
        return result.IsValid;
    }
}
