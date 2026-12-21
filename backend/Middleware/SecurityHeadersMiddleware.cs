namespace HelloBuddy.Middleware;

public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
        headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";

        var path = context.Request.Path.Value?.ToLowerInvariant() ?? string.Empty;

        // Block direct static access to source code, backups, SQL scripts, docs, tests, config
        if (path.StartsWith("/backend") ||
            path.StartsWith("/tests") ||
            path.StartsWith("/backups") ||
            path.StartsWith("/.git") ||
            path.StartsWith("/.vercel") ||
            path.StartsWith("/api/_") ||
            path.EndsWith(".sql") ||
            path.EndsWith(".bak") ||
            path.EndsWith(".bat") ||
            path.EndsWith(".csproj") ||
            path.EndsWith(".cs") ||
            (path.EndsWith(".json") && !path.StartsWith("/api/") && !path.StartsWith("/documentation/api-testing")))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        if (path.StartsWith("/api/") ||
            path == "/" ||
            path.EndsWith(".html") ||
            path.EndsWith("/admin") ||
            path.EndsWith("/hr") ||
            path.EndsWith("/user") ||
            path.EndsWith("/index"))
        {
            headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0";
            headers["Pragma"] = "no-cache";
            headers["Expires"] = "0";
        }

        await _next(context);
    }
}
