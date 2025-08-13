using Microsoft.AspNetCore.Authentication;
using SecureWebApi;

//https://learn.microsoft.com/en-us/aspnet/core/security/?view=aspnetcore-8.0

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
// Add services to the container.
builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = SecureWebApiScheme.JWTAuthen;
}).AddScheme<AuthenticationSchemeOptions, JWTAuthenticationHandler>(authenticationScheme: SecureWebApiScheme.JWTAuthen, null)
.AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(authenticationScheme: SecureWebApiScheme.ApiKey, null);

builder.Services.AddAuthorization();

var app = builder.Build();

// Configure the HTTP request pipeline.

app.UseHttpsRedirection();

app.UseRouting();

app.UseAuthentication();

app.UseAuthorization();

app.MapControllers();

app.Run();