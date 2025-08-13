using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using System.Text.Encodings.Web;

internal class JWTAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public JWTAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, ISystemClock clock) : base(options, logger, encoder, clock)
    {
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var endpoint = Context.GetEndpoint();

        if (endpoint?.Metadata?.GetMetadata<IAllowAnonymous>() != null)
        {
            return await Task.FromResult(AuthenticateResult.NoResult());
        }

        if(string.IsNullOrEmpty(Request.Headers["Authorize"]))
        {
            return await Task.FromResult(AuthenticateResult.Fail("Missing token"));
        };

        return await Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new System.Security.Claims.ClaimsPrincipal(), Scheme.Name)));
    }
}