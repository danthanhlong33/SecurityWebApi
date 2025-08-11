using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;

namespace SecureWebApi
{
    /// <summary>
    /// Scheme(AuthenticationType): mechanism authentication (JWT Bearer, Cookies, OAuth2, ...)
    /// 
    /// </summary>
    public class MyProgram
    {
        public static void MyMain(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

            //read authentication information(token, cookie) to create ClaimsPrincipal\
            //return Authentication Builder
            builder.Services.AddAuthentication(defaultScheme: "Bearer");

            //Use AuthenticationOptions for more details
            builder.Services.AddAuthentication(
            #region configure Authentication Scheme
                options =>
            {
                options.DefaultScheme = JwtBearerDefaults.AuthenticationScheme; //fallback for all other schemes

                //Whích scheme to use for user authentication from request
                //eg: [Authorize] run -> get JWT from header -> authenticate
                options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;

                //Which scheme to use for authenticate failed
                //eg: call api without login -> return 401 or redirect to login page
                options.DefaultChallengeScheme = CookieAuthenticationDefaults.AuthenticationScheme;

                //Which scheme to use when requiring login
                //eg: OAuth successfully -> create cookie session
                options.DefaultSignInScheme = GoogleDefaults.AuthenticationScheme;

                //Which scheme to use for logout
                //eg: User logout, remove cookie/session
                options.DefaultSignOutScheme = JwtBearerDefaults.AuthenticationScheme;

                //Which scheme to use when not enough permissions
                //eg:  
                options.DefaultForbidScheme = string.Empty;

                //Prevent SignIn of an unauthenticated user (ClaimsIdentity.IsAuthenticated == false).
                options.RequireAuthenticatedSignIn = true;

                //Prevent framework from automatically selecting default scheme if only 1 scheme is registered.
                //Force dev to specify scheme when configuring.
                //options.DisableAutoDefaultScheme = false;
            })
            #endregion

            #region configure Authentication Scheme Handler
                //Add/register handler, it hasn't authenticate happen 

            #region built-in
                //There's no requirement for what the token should look like — it can be:
                //A random string(a94b...xyz)
                //Or a JWT
                //Or any other format the server understands.
                //Authorization: Bearer <token>
                .AddBearerToken(JwtBearerDefaults.AuthenticationScheme)
                .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme) //JWT Bearer Handler
                .AddJwtBearer(options =>
                {
                    options.Events = new JwtBearerEvents()
                    {
                        OnTokenValidated = context =>
                        {
                            //add more condition validate
                            var userId = context?.Principal?.FindFirst("sub")?.Value;
                            if (string.IsNullOrEmpty(userId))
                            {
                                context.Fail("Missing sub claim");
                            }
                            return Task.CompletedTask;
                        }
                    };
                })
                //Remote Scheme
                .AddGoogle(googleOptions =>
                {
                    googleOptions.ClientId = "<GOOGLE_CLIENT_ID>";
                    googleOptions.ClientSecret = "<GOOGLE_CLIENT_SECRET>";
                })
            #endregion

            #region custom
                .AddScheme<AuthenticationSchemeOptions, JWTAuthHandler>(SecureWebApiScheme.JWTAuthen, null)
            #endregion
            #endregion
                ;
            ;

            #region Policy Scheme

            // ASP.NET Core doesn't have Scheme fallback mechanism
            // So if request doesn't have JwtAuthen, this is will failed
            builder.Services.AddAuthentication(options =>
            {
                options.DefaultScheme = SecureWebApiScheme.JWTAuthen; // use JWTAuthen scheme for all of requests
                options.DefaultChallengeScheme = SecureWebApiScheme.JWTAuthen;

                // even we remove 2 options above, the first scheme will be choose;

                //one way to fix:
                /*
                 * [Authorize(AuthenticationSchemes = SecureWebApiScheme.ApiKey)]
                    public class ApiController : ControllerBase
                    
                    ASP .NET Core will skip JWTAuthHandler and choose API Key scheme
                 */

            })
            .AddScheme<AuthenticationSchemeOptions, JWTAuthHandler>(SecureWebApiScheme.JWTAuthen, null)
            .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthHandler>(SecureWebApiScheme.ApiKey, null);

            /*
             * Prefered:
             * [Authorize] // No need to specify policy
             */

            builder.Services.AddAuthentication("DynamicScheme")
                .AddPolicyScheme(
                authenticationScheme: "DynamicScheme",
                displayName: "Friendly Dynamic Scheme name",
                policy =>
                {
                    policy.ForwardDefaultSelector = context =>
                    {
                        if (context.Request.Headers.ContainsKey("X-API-KEY"))
                            return SecureWebApiScheme.ApiKey;

                        return SecureWebApiScheme.JWTAuthen;
                    };
                })
                .AddScheme<AuthenticationSchemeOptions, JWTAuthHandler>(SecureWebApiScheme.JWTAuthen, null)
                .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthHandler>(SecureWebApiScheme.ApiKey, null);

            /*
             * Run BOTH authentication handlers in parallel
               If either succeeds → authenticated
             * [Authorize(Policy = "JwtOrApiKey")]
                public class ApiController : ControllerBase
             */

            builder.Services.AddAuthorization(options =>
            {
                options.AddPolicy("JwtOrApiKey", policy =>
                    policy.AddAuthenticationSchemes(SecureWebApiScheme.JWTAuthen, SecureWebApiScheme.ApiKey)
                          .RequireAuthenticatedUser());
            });

            #endregion


            #region AddRemoteScheme
            /*
             * AddRemoteScheme <=> Remote authentication
Meaning
                register an authentication scheme to connect to an external authentication service (remote authentication).

                OAuth, OpenID Connect, Google, Facebook, Microsoft Account, … handlers all inherit from "RemoteAuthenticationHandler".

                In other words: if you want to write your own provider like Google/Facebook login, use AddRemoteScheme.
             */

            #endregion

            var app = builder.Build();

            //Nếu IP không thuộc whitelist hoặc User-Agent bị block → trả ngay HTTP 403 mà không chạy vào Authentication
            app.UseMiddleware<RequestValidationMiddleware>();

            //Request come to Authentication middleware, use Scheme and Scheme Handler to validate
            app.UseAuthentication();



            //Check permissions based on policy, role, claims after authentication
            builder.Services.AddAuthorization(); // Default Policy

            builder.Services.AddAuthorization(options =>
            {
                // 2.1. Default Policy
                options.DefaultPolicy = new AuthorizationPolicyBuilder()
                    .RequireAuthenticatedUser()
                    .Build();

                // 2.2. Policy fallback (if action/controller don't have [Authorize])
                options.FallbackPolicy = new AuthorizationPolicyBuilder()
                    .RequireAuthenticatedUser()
                    .Build();

                // 2.3. Policy named
                options.AddPolicy("AdminOnly", policy =>
                {
                    policy.RequireRole("Admin"); // role-based: [Authorize(Policy = "AdminOnly")]
                });

                options.AddPolicy("RequireEmail", policy =>
                {
                    policy.RequireClaim("email"); // claim-based
                });

                options.AddPolicy("Over18", policy =>
                {
                    policy.RequireAssertion(context =>
                        context.User.HasClaim(c => c.Type == "Age" && int.Parse(c.Value) >= 18));
                });
            });

            // 1. Xử lý exception toàn cục (nếu có)
            app.UseExceptionHandler("/error");
            // hoặc app.UseDeveloperExceptionPage(); (chỉ dùng khi dev)

            // 2. HTTPS redirection: Cần chạy sớm để tránh xử lý request HTTP không bảo mật
            app.UseHttpsRedirection();

            // 3. Static files (nếu có): Nếu request là file tĩnh thì không cần đi sâu hơn vào pipeline
            app.UseStaticFiles();

            // 4. Routing: Xác định route endpoint nào sẽ xử lý request
            app.UseRouting();

            //5. Create ClaimsPrincipal and assign to HttpContext.User. If unauthenticate HttpContext.User = Anonymous
            //No blocking request, only assign HttpContext.User
            app.UseAuthentication();

            // 6. Authorization: Check access based on HttpContext.User
            //If endpoint has [Authorize] -> 401 Unauthorize
            app.UseAuthorization();

            // 7. Endpoint mapping
            app.MapControllers();

            app.Run();

        }
    }
}
