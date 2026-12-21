using System.Threading.RateLimiting;
using HelloBuddy.Data;
using HelloBuddy.Middleware;
using HelloBuddy.Services;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.FileProviders;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Server=localhost;Database=HelloBuddyDB;Trusted_Connection=True;TrustServerCertificate=True;";

// EF Core SQL Server DbContext
builder.Services.AddDbContext<HelloBuddyDbContext>(options =>
    options.UseSqlServer(connectionString));

// Application Services (DI)
builder.Services.AddSingleton<SecurityService>();
builder.Services.AddScoped<AuditService>();
builder.Services.AddScoped<LeaveService>();

builder.Services.AddControllers();

// CORS policy (supports localhost dev servers + same origin)
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        policy.SetIsOriginAllowed(origin =>
        {
            if (string.IsNullOrEmpty(origin)) return true;
            if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri)) return false;
            return uri.Host is "localhost" or "127.0.0.1" || uri.Host.EndsWith(".vercel.app");
        })
        .AllowAnyMethod()
        .AllowAnyHeader()
        .AllowCredentials();
    });
});

// Rate limiting on sensitive authentication endpoints
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (ctx, _) =>
    {
        ctx.HttpContext.Response.ContentType = "application/json";
        await ctx.HttpContext.Response.WriteAsync("{\"message\":\"Too many requests. Please wait a minute and try again.\"}");
    };
    options.AddPolicy("auth", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "local",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 30,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});

var app = builder.Build();

// Initialize HelloBuddyDB schema, seed roles/permissions/departments/leave types, and safely migrate UserAuthDB users
await DatabaseInitializer.InitializeAsync(app.Services, app.Configuration, app.Logger);

// Middleware pipeline
app.UseMiddleware<ExceptionMiddleware>();
app.UseCors("AllowFrontend");
app.UseRateLimiter();
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<SessionAuthMiddleware>();

// Lightweight OpenAPI / API Discovery endpoint (no external NuGet dependency required)
app.MapGet("/api/openapi", () => Results.Ok(new
{
    title = "Hello Buddy — Employee & Access Management System API",
    version = "2.0.0",
    backend = "ASP.NET Core 10 + Entity Framework Core + SQL Server (HelloBuddyDB)",
    auth = "Bearer session token (SHA-256 hashed in DB) + HttpOnly SameSite=Strict cookie",
    endpoints = new
    {
        auth = new[] { "POST /api/auth/register", "POST /api/auth/login", "POST /api/auth/logout", "GET /api/auth/me", "POST /api/auth/change-password", "POST /api/auth/forgot-password", "POST /api/auth/reset-password", "PATCH /api/auth/preferences", "GET /api/auth/sessions", "DELETE /api/auth/sessions/{id}", "GET /api/auth/activity" },
        employees = new[] { "GET /api/employees", "GET /api/employees/{id}", "POST /api/employees", "PUT /api/employees/{id}", "PATCH /api/employees/{id}/status" },
        departments = new[] { "GET /api/departments", "GET /api/departments/{id}", "POST /api/departments", "PUT /api/departments/{id}", "DELETE /api/departments/{id}", "GET /api/departments/designations", "POST /api/departments/designations" },
        roles = new[] { "GET /api/roles", "POST /api/roles", "PUT /api/roles/{id}", "GET /api/permissions", "PUT /api/roles/{id}/permissions", "PUT /api/users/{id}/roles" },
        attendance = new[] { "POST /api/attendance/check-in", "POST /api/attendance/check-out", "GET /api/attendance/my", "GET /api/attendance", "GET /api/attendance/{id}", "POST /api/attendance/corrections", "GET /api/attendance/corrections", "PATCH /api/attendance/corrections/{id}/review" },
        leaves = new[] { "GET /api/leaves/types", "GET /api/leaves/balance", "POST /api/leaves", "GET /api/leaves/my", "GET /api/leaves", "GET /api/leaves/{id}", "PATCH /api/leaves/{id}/approve", "PATCH /api/leaves/{id}/reject", "PATCH /api/leaves/{id}/cancel" },
        dashboard = new[] { "GET /api/dashboard/admin", "GET /api/dashboard/hr", "GET /api/dashboard/employee" },
        reports = new[] { "GET /api/reports/employees", "GET /api/reports/attendance", "GET /api/reports/leaves" },
        admin = new[] { "GET /api/health", "GET /api/admin/users", "POST /api/admin/users", "PUT /api/admin/users/{id}", "PATCH /api/admin/users/{id}/reset-password", "PATCH /api/admin/users/{id}/unlock", "GET /api/admin/audit-logs", "POST /api/admin/sessions/cleanup" }
    }
}));

// Static frontend files served from repository root
var projectDirectory = Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, ".."));
if (Directory.Exists(projectDirectory))
{
    var fileProvider = new PhysicalFileProvider(projectDirectory);
    app.UseDefaultFiles(new DefaultFilesOptions
    {
        FileProvider = fileProvider,
        DefaultFileNames = new List<string> { "index.html" }
    });
    app.UseStaticFiles(new StaticFileOptions
    {
        FileProvider = fileProvider,
        OnPrepareResponse = ctx =>
        {
            if (Path.GetExtension(ctx.File.Name).Equals(".html", StringComparison.OrdinalIgnoreCase))
            {
                ctx.Context.Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0";
                ctx.Context.Response.Headers["Pragma"] = "no-cache";
                ctx.Context.Response.Headers["Expires"] = "0";
            }
        }
    });
}

app.MapControllers();

app.Run();
