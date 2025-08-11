using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using System.Text.Encodings.Web;

public abstract class BaseAuthHandler<TOptions> : AuthenticationHandler<TOptions>
    where TOptions : AuthenticationSchemeOptions, new()
{
    protected BaseAuthHandler(
        IOptionsMonitor<TOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        ISystemClock clock)
        : base(options, logger, encoder, clock)
    {
    }

    //ClaimPrincipal > ClaimsIdentity > List<Claim> + AuthenticationType = SchemeName
    protected ClaimsPrincipal CreatePrincipal(string userId, string scheme, params Claim[] extraClaims)
    {
        var claims = new List<Claim> { new Claim(ClaimTypes.NameIdentifier, userId) };
        claims.AddRange(extraClaims);

        var identity = new ClaimsIdentity(claims, scheme);
        return new ClaimsPrincipal(identity);
    }
}

public class JWTAuthHandler : BaseAuthHandler<AuthenticationSchemeOptions>
{
    public JWTAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        ISystemClock clock)
        : base(options, logger, encoder, clock)
    {

    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        throw new NotImplementedException();
    }
}

public class ApiKeyAuthHandler : BaseAuthHandler<AuthenticationSchemeOptions>
{
    private readonly IConfiguration _configuration;
    public ApiKeyAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        ISystemClock clock,
        IConfiguration configuration
        )
        : base(options, logger, encoder, clock)
    {
        _configuration = configuration;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-API-KEY", out var apiKeyHeader))
            return Task.FromResult(AuthenticateResult.NoResult());

        var validKey = _configuration["ApiKey:Value"];
        if (apiKeyHeader == validKey)
        {
            var principal = CreatePrincipal("api-client", Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(principal, Scheme.Name)
            ));
        }

        return Task.FromResult(AuthenticateResult.Fail("Invalid API Key"));
    }
}

