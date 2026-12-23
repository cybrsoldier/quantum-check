using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace SeedShop.Auth;

public interface ITokenService
{
    string Issue(string subject, params string[] roles);

    ClaimsPrincipal? Read(string token);
}

public sealed class TokenService : ITokenService
{
    private const string Issuer = "https://seeds.example.com";

    private readonly SigningCredentials _credentials;
    private readonly TimeSpan _lifetime;

    public TokenService(SecurityKey key, string algorithm, TimeSpan lifetime)
    {
        _credentials = new SigningCredentials(key, algorithm);
        _lifetime = lifetime;
    }

    public string Issue(string subject, params string[] roles)
    {
        var claims = roles.Select(role => new Claim(ClaimTypes.Role, role))
            .Prepend(new Claim(JwtRegisteredClaimNames.Sub, subject));
        var token = new JwtSecurityToken(
            issuer: Issuer,
            claims: claims,
            expires: DateTime.UtcNow.Add(_lifetime),
            signingCredentials: _credentials);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public ClaimsPrincipal? Read(string token)
    {
        var rules = new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidateAudience = false,
            IssuerSigningKey = _credentials.Key,
        };
        try
        {
            return new JwtSecurityTokenHandler().ValidateToken(token, rules, out _);
        }
        catch (SecurityTokenException)
        {
            return null;
        }
    }
}
