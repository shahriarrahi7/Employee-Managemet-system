using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.Services;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Middleware;

public class SessionAuthMiddleware
{
    public const string AuthCookieName = "hb_auth_token";
    private readonly RequestDelegate _next;

    public SessionAuthMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, HelloBuddyDbContext db, SecurityService security)
    {
        // Support both Authorization: Bearer <token> and HttpOnly cookie
        string? rawToken = null;
        var authHeader = context.Request.Headers.Authorization.ToString();
        if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            rawToken = authHeader["Bearer ".Length..].Trim();
        }
        else if (context.Request.Cookies.TryGetValue(AuthCookieName, out var cookieToken) && !string.IsNullOrWhiteSpace(cookieToken))
        {
            rawToken = cookieToken.Trim();
        }

        if (!string.IsNullOrEmpty(rawToken))
        {
            try
            {
                var tokenHash = security.HashToken(rawToken);
                var now = DateTime.UtcNow;

                var session = await db.UserSessions
                    .AsNoTracking()
                    .AsSplitQuery()
                    .Include(s => s.User)
                        .ThenInclude(u => u.UserRoles)
                            .ThenInclude(ur => ur.Role)
                                .ThenInclude(r => r.RolePermissions)
                                    .ThenInclude(rp => rp.Permission)
                    .Include(s => s.User)
                        .ThenInclude(u => u.Employee)
                    .FirstOrDefaultAsync(s =>
                        s.TokenHash == tokenHash &&
                        !s.IsRevoked &&
                        s.ExpiresAt > now);

                if (session is not null && session.User.IsActive &&
                    (session.User.Employee is null || session.User.Employee.IsActive))
                {
                    var roles = session.User.UserRoles
                        .Select(ur => ur.Role.Name)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    if (roles.Count == 0 && !string.IsNullOrWhiteSpace(session.User.LegacyRole))
                    {
                        roles.Add(session.User.LegacyRole.Equals("admin", StringComparison.OrdinalIgnoreCase)
                            ? SystemRoles.SuperAdmin
                            : SystemRoles.Employee);
                    }

                    var permissions = session.User.UserRoles
                        .SelectMany(ur => ur.Role.RolePermissions)
                        .Select(rp => rp.Permission.Name)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    var authCtx = new AuthContext(
                        SessionId: session.Id,
                        SessionCreatedAt: DateTime.SpecifyKind(session.CreatedAt, DateTimeKind.Utc),
                        SessionExpiresAt: DateTime.SpecifyKind(session.ExpiresAt, DateTimeKind.Utc),
                        UserId: session.User.Id,
                        Username: session.User.Username,
                        FullName: session.User.FullName,
                        Email: session.User.Email,
                        IsActive: session.User.IsActive,
                        TwoFactorEnabled: session.User.TwoFactorEnabled,
                        LoginAlertsEnabled: session.User.LoginAlertsEnabled,
                        LastLoginAt: session.User.LastLoginAt.HasValue ? DateTime.SpecifyKind(session.User.LastLoginAt.Value, DateTimeKind.Utc) : null,
                        CreatedAt: DateTime.SpecifyKind(session.User.CreatedAt, DateTimeKind.Utc),
                        EmployeeId: session.User.Employee?.Id,
                        EmployeeDepartmentId: session.User.Employee?.DepartmentId,
                        Roles: roles,
                        Permissions: permissions
                    );

                    context.Items[HttpContextAuthExtensions.AuthContextItemKey] = authCtx;
                }
            }
            catch
            {
                // Leave unauthenticated on lookup failure
            }
        }

        await _next(context);
    }
}
