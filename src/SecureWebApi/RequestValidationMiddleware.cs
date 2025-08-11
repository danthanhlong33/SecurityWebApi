namespace SecureWebApi
{
    /// <summary>
    /// Không nên nhồi quá nhiều logic phức tạp vào đây → tránh làm chậm toàn bộ request.
    /// </summary>
    public class RequestValidationMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly HashSet<string> _allowedIps = new() { "127.0.0.1", "::1" }; // Whitelist IP
        private readonly HashSet<string> _blockedUserAgents = new() { "BadBot", "EvilScraper" }; // Block list UA

        public RequestValidationMiddleware(RequestDelegate next)
        {
            _next = next;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            var remoteIp = context.Connection.RemoteIpAddress?.ToString();
            var userAgent = context.Request.Headers["User-Agent"].ToString();

            // Kiểm tra IP
            if (!string.IsNullOrEmpty(remoteIp) && !_allowedIps.Contains(remoteIp))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsync("Access denied: IP not allowed.");
                return;
            }

            // Kiểm tra User-Agent
            if (!string.IsNullOrEmpty(userAgent) &&
                _blockedUserAgents.Any(ua => userAgent.Contains(ua, StringComparison.OrdinalIgnoreCase)))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsync("Access denied: User-Agent blocked.");
                return;
            }

            // Nếu qua được kiểm tra → tiếp tục pipeline
            await _next(context);
        }
    }
}
