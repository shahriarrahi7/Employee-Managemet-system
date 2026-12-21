using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Middleware;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;
    private readonly AuditService _audit;
    private readonly LeaveService _leaves;
    private readonly IConfiguration _config;

    public AuthController(
        HelloBuddyDbContext db,
        SecurityService security,
        AuditService audit,
        LeaveService leaves,
        IConfiguration config)
    {
        _db = db;
        _security = security;
        _audit = audit;
        _leaves = leaves;
        _config = config;
    }

    /// <summary>Public registration — supports User ('Employee') or Admin ('Super Admin') account selection.</summary>
    [HttpPost("register")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Register([FromBody] RegisterRequestDto dto)
    {
        if (dto.Password != dto.ConfirmPassword)
            return BadRequest(new { message = "Passwords do not match." });

        var pwdError = _security.ValidatePasswordPolicy(dto.Password);
        if (pwdError is not null)
            return BadRequest(new { message = pwdError });

        var username = dto.Username.Trim();
        var email = _security.CleanOptional(dto.Email, 150);
        if (email is not null && !_security.IsValidEmail(email))
            return BadRequest(new { message = "Please enter a valid email address." });

        if (await _db.Users.AnyAsync(u => u.Username.ToLower() == username.ToLower()))
            return Conflict(new { message = "This username is already registered." });

        if (email is not null && await _db.Users.AnyAsync(u => u.Email != null && u.Email.ToLower() == email.ToLower()))
            return Conflict(new { message = "This email address is already registered." });

        var requestedRole = (dto.Role ?? string.Empty).Trim();
        var isAdminAccount = requestedRole.Equals("admin", StringComparison.OrdinalIgnoreCase)
                             || requestedRole.Equals(SystemRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase);

        // Optional config gate: set Security:AdminRegistrationCode to restrict public Admin sign-ups in production
        var requiredAdminCode = _config.GetValue<string>("Security:AdminRegistrationCode");
        if (isAdminAccount && !string.IsNullOrWhiteSpace(requiredAdminCode) &&
            !string.Equals(dto.AdminCode?.Trim(), requiredAdminCode, StringComparison.Ordinal))
        {
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "A valid admin registration code is required to create an Admin account." });
        }

        var targetRoleName = isAdminAccount ? SystemRoles.SuperAdmin : SystemRoles.Employee;

        var ip = _security.GetClientIp(HttpContext);
        var assignedRole = await _db.Roles.FirstOrDefaultAsync(r => r.Name == targetRoleName);
        if (assignedRole is null)
            return StatusCode(500, new { message = $"Role '{targetRoleName}' is not configured." });

        var (hash, salt) = _security.HashPassword(dto.Password);
        var fullName = _security.CleanOptional(dto.FullName, 120) ?? username;

        await using var tx = await _db.Database.BeginTransactionAsync();
        var user = new User
        {
            Username = username,
            FullName = fullName,
            Email = email,
            PasswordHash = hash,
            PasswordSalt = salt,
            LegacyRole = targetRoleName,
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        _db.UserRoles.Add(new UserRole
        {
            UserId = user.Id,
            RoleId = assignedRole.Id,
            AssignedAt = DateTime.UtcNow
        });

        // Automatically create linked Employee record if a department exists
        var preferredDeptCode = isAdminAccount ? "ADMIN" : "OPS";
        var defaultDept = await _db.Departments.FirstOrDefaultAsync(d => d.IsActive && d.Code == preferredDeptCode)
                          ?? await _db.Departments.FirstOrDefaultAsync(d => d.IsActive);
        if (defaultDept is not null)
        {
            var safeSlug = new string(username.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
            if (string.IsNullOrEmpty(safeSlug)) safeSlug = "user";
            var empEmail = email ?? $"{safeSlug}.{user.Id}@hellobuddy.local";
            var existingEmp = await _db.Employees.FirstOrDefaultAsync(e => e.Email.ToLower() == empEmail.ToLower());
            if (existingEmp is not null && existingEmp.UserId is null)
            {
                existingEmp.UserId = user.Id;
                existingEmp.UpdatedAt = DateTime.UtcNow;
                await _db.SaveChangesAsync();
                await _leaves.EnsureBalancesForEmployeeAsync(existingEmp.Id, DateTime.UtcNow.Year);
            }
            else if (existingEmp is null)
            {
                var emp = new Employee
                {
                    EmployeeCode = await DatabaseInitializer.GenerateNextEmployeeCodeAsync(_db),
                    FullName = fullName,
                    Email = empEmail,
                    DepartmentId = defaultDept.Id,
                    UserId = user.Id,
                    JoiningDate = DateOnly.FromDateTime(DateTime.UtcNow),
                    EmploymentStatus = "Active",
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                };
                _db.Employees.Add(emp);
                await _db.SaveChangesAsync();
                await _leaves.EnsureBalancesForEmployeeAsync(emp.Id, DateTime.UtcNow.Year);
            }
        }

        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        await _audit.LogAsync(user.Id, user.Username, "REGISTER", "User", user.Id.ToString(),
            $"Public account registered with {targetRoleName} role.", ip);

        return StatusCode(StatusCodes.Status201Created, new
        {
            message = $"Account created successfully as {targetRoleName}! You can now sign in.",
            id = user.Id,
            username = user.Username,
            role = targetRoleName
        });
    }

    [HttpPost("login")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Login([FromBody] LoginRequestDto dto)
    {
        var maxAttempts = _config.GetValue("Security:MaxFailedLoginAttempts", 5);
        var lockoutMinutes = _config.GetValue("Security:LockoutMinutes", 15);
        var sessionMinutes = dto.RememberMe
            ? _config.GetValue("Security:ExtendedSessionMinutes", 120)
            : _config.GetValue("Security:SessionLifetimeMinutes", 30);

        var identifier = dto.Username.Trim();
        var ip = _security.GetClientIp(HttpContext);
        var userAgent = _security.CleanOptional(Request.Headers.UserAgent.ToString(), 255);

        var user = await _db.Users
            .Include(u => u.UserRoles)
                .ThenInclude(ur => ur.Role)
                    .ThenInclude(r => r.RolePermissions)
                        .ThenInclude(rp => rp.Permission)
            .Include(u => u.Employee)
            .Where(u =>
                u.Username.ToLower() == identifier.ToLower() ||
                (u.Email != null && u.Email.ToLower() == identifier.ToLower()))
            .OrderBy(u => u.Username.ToLower() == identifier.ToLower() ? 0 : 1)
            .FirstOrDefaultAsync();

        if (user is null)
        {
            await _audit.LogAsync(null, identifier, "LOGIN_FAILED", "User", null,
                "Login attempted with unknown username/email.", ip);
            return Unauthorized(new { message = "Invalid username or password." });
        }

        if (!user.IsActive || (user.Employee is not null && !user.Employee.IsActive))
        {
            await _audit.LogAsync(user.Id, user.Username, "LOGIN_BLOCKED", "User", user.Id.ToString(),
                "Inactive account attempted login.", ip);
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                message = "Your account or employee record is inactive. Please contact HR or an administrator."
            });
        }

        if (user.LockoutUntil.HasValue && user.LockoutUntil.Value > DateTime.UtcNow)
        {
            var minsLeft = Math.Max(1, (int)Math.Ceiling((user.LockoutUntil.Value - DateTime.UtcNow).TotalMinutes));
            await _audit.LogAsync(user.Id, user.Username, "LOGIN_BLOCKED", "User", user.Id.ToString(),
                $"Locked account attempted login ({minsLeft}m left).", ip);
            return StatusCode(StatusCodes.Status423Locked, new
            {
                message = $"Account temporarily locked due to repeated failed attempts. Try again in {minsLeft} minute(s)."
            });
        }

        if (!_security.VerifyPassword(dto.Password, user.PasswordHash, user.PasswordSalt))
        {
            user.FailedLoginAttempts++;
            if (user.FailedLoginAttempts >= maxAttempts)
            {
                user.LockoutUntil = DateTime.UtcNow.AddMinutes(lockoutMinutes);
                await _db.SaveChangesAsync();
                await _audit.LogAsync(user.Id, user.Username, "ACCOUNT_LOCKED", "User", user.Id.ToString(),
                    $"Account locked for {lockoutMinutes} minutes after {user.FailedLoginAttempts} failed attempts.", ip);
                return StatusCode(StatusCodes.Status423Locked, new
                {
                    message = $"Too many failed attempts. Account locked for {lockoutMinutes} minutes."
                });
            }

            await _db.SaveChangesAsync();
            var remaining = maxAttempts - user.FailedLoginAttempts;
            await _audit.LogAsync(user.Id, user.Username, "LOGIN_FAILED", "User", user.Id.ToString(),
                $"Invalid password ({remaining} attempt(s) remaining).", ip);
            return Unauthorized(new
            {
                message = $"Invalid username or password. {remaining} attempt(s) remaining before lockout."
            });
        }

        var now = DateTime.UtcNow;
        var expiresAt = now.AddMinutes(sessionMinutes);
        user.FailedLoginAttempts = 0;
        user.LockoutUntil = null;
        user.LastLoginAt = now;

        var rawToken = _security.GenerateSecureToken();
        var tokenHash = _security.HashToken(rawToken);

        _db.UserSessions.Add(new UserSession
        {
            UserId = user.Id,
            TokenHash = tokenHash,
            CreatedAt = now,
            LastActivityAt = now,
            ExpiresAt = expiresAt,
            IpAddress = ip,
            UserAgent = userAgent,
            IsRevoked = false
        });
        await _db.SaveChangesAsync();

        // Also issue HttpOnly SameSite=Strict cookie for defense-in-depth
        Response.Cookies.Append(SessionAuthMiddleware.AuthCookieName, rawToken, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = Request.IsHttps,
            Expires = expiresAt,
            Path = "/"
        });

        var roles = user.UserRoles.Select(ur => ur.Role.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (roles.Count == 0)
            roles.Add(user.LegacyRole.Equals("admin", StringComparison.OrdinalIgnoreCase) ? SystemRoles.SuperAdmin : SystemRoles.Employee);

        var permissions = user.UserRoles
            .SelectMany(ur => ur.Role.RolePermissions)
            .Select(rp => rp.Permission.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var isSuperAdmin = roles.Contains(SystemRoles.SuperAdmin, StringComparer.OrdinalIgnoreCase);
        var isHrOrMgr = roles.Contains(SystemRoles.HrManager, StringComparer.OrdinalIgnoreCase) ||
                        roles.Contains(SystemRoles.DepartmentManager, StringComparer.OrdinalIgnoreCase);
        var primaryRole = isSuperAdmin ? SystemRoles.SuperAdmin
            : roles.Contains(SystemRoles.HrManager, StringComparer.OrdinalIgnoreCase) ? SystemRoles.HrManager
            : roles.Contains(SystemRoles.DepartmentManager, StringComparer.OrdinalIgnoreCase) ? SystemRoles.DepartmentManager
            : roles.First();
        var dashboard = isSuperAdmin ? "admin.html" : isHrOrMgr ? "hr.html" : "user.html";

        await _audit.LogAsync(user.Id, user.Username, "LOGIN_SUCCESS", "User", user.Id.ToString(),
            $"Signed in as '{primaryRole}'. Session expires in {sessionMinutes}m.", ip);

        return Ok(new
        {
            message = "Login successful! Welcome back.",
            token = rawToken,
            expiresAt,
            username = user.Username,
            role = primaryRole,
            dashboard,
            user = new
            {
                id = user.Id,
                username = user.Username,
                fullName = user.FullName,
                email = user.Email,
                role = primaryRole,
                roles,
                permissions,
                employeeId = user.Employee?.Id,
                employeeCode = user.Employee?.EmployeeCode,
                departmentId = user.Employee?.DepartmentId,
                isActive = user.IsActive,
                twoFactorEnabled = user.TwoFactorEnabled,
                loginAlertsEnabled = user.LoginAlertsEnabled,
                lastLoginAt = user.LastLoginAt,
                createdAt = user.CreatedAt
            }
        });
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout([FromBody] LogoutRequestDto? dto)
    {
        var ip = _security.GetClientIp(HttpContext);
        string? rawToken = null;
        var authHeader = Request.Headers.Authorization.ToString();
        if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            rawToken = authHeader["Bearer ".Length..].Trim();
        else if (Request.Cookies.TryGetValue(SessionAuthMiddleware.AuthCookieName, out var cookieToken))
            rawToken = cookieToken;

        Response.Cookies.Delete(SessionAuthMiddleware.AuthCookieName, new CookieOptions { Path = "/" });

        if (!string.IsNullOrEmpty(rawToken))
        {
            var tokenHash = _security.HashToken(rawToken);
            var session = await _db.UserSessions
                .Include(s => s.User)
                .FirstOrDefaultAsync(s => s.TokenHash == tokenHash && !s.IsRevoked);

            if (session is not null)
            {
                session.IsRevoked = true;
                await _db.SaveChangesAsync();

                var reason = dto?.Reason?.Trim().ToLowerInvariant() ?? "logout";
                var action = reason == "back_forward" ? "SESSION_REVOKED"
                    : reason == "timeout" ? "SESSION_TIMEOUT" : "LOGOUT";
                await _audit.LogAsync(session.UserId, session.User.Username, action, "UserSession",
                    session.Id.ToString(), $"Session ended ({reason}).", ip);
            }
        }

        return Ok(new { message = "Signed out and session revoked." });
    }

    [HttpGet("me")]
    [RequireAuth]
    public async Task<IActionResult> Me()
    {
        var auth = HttpContext.GetAuthContext()!;
        var session = await _db.UserSessions.FindAsync(auth.SessionId);
        if (session is not null)
        {
            session.LastActivityAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();
        }

        var activeSessionsCount = await _db.UserSessions.CountAsync(s =>
            s.UserId == auth.UserId && !s.IsRevoked && s.ExpiresAt > DateTime.UtcNow);

        var emp = auth.EmployeeId.HasValue
            ? await _db.Employees
                .Include(e => e.Department)
                .Include(e => e.Designation)
                .FirstOrDefaultAsync(e => e.Id == auth.EmployeeId.Value)
            : null;

        return Ok(new
        {
            user = new
            {
                id = auth.UserId,
                username = auth.Username,
                fullName = auth.FullName,
                email = auth.Email,
                role = auth.PrimaryRole,
                dashboard = auth.DashboardTarget,
                roles = auth.Roles,
                permissions = auth.Permissions,
                isActive = auth.IsActive,
                twoFactorEnabled = auth.TwoFactorEnabled,
                loginAlertsEnabled = auth.LoginAlertsEnabled,
                lastLoginAt = auth.LastLoginAt,
                createdAt = auth.CreatedAt,
                employeeId = emp?.Id,
                employeeCode = emp?.EmployeeCode,
                departmentId = emp?.DepartmentId,
                departmentName = emp?.Department?.Name,
                designationTitle = emp?.Designation?.Title
            },
            session = new
            {
                id = auth.SessionId,
                createdAt = auth.SessionCreatedAt,
                expiresAt = auth.SessionExpiresAt,
                activeSessionsCount
            }
        });
    }

    [HttpPost("change-password")]
    [RequireAuth]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequestDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (dto.NewPassword != dto.ConfirmPassword)
            return BadRequest(new { message = "New passwords do not match." });
        if (dto.CurrentPassword == dto.NewPassword)
            return BadRequest(new { message = "New password must differ from current password." });

        var pwdError = _security.ValidatePasswordPolicy(dto.NewPassword);
        if (pwdError is not null)
            return BadRequest(new { message = pwdError });

        var user = await _db.Users.FindAsync(auth.UserId);
        if (user is null) return NotFound(new { message = "Account not found." });

        var ip = _security.GetClientIp(HttpContext);
        if (!_security.VerifyPassword(dto.CurrentPassword, user.PasswordHash, user.PasswordSalt))
        {
            await _audit.LogAsync(auth.UserId, auth.Username, "PASSWORD_CHANGE_FAILED", "User",
                auth.UserId.ToString(), "Incorrect current password supplied.", ip);
            return BadRequest(new { message = "Current password is incorrect." });
        }

        var (hash, salt) = _security.HashPassword(dto.NewPassword);
        user.PasswordHash = hash;
        user.PasswordSalt = salt;
        user.UpdatedAt = DateTime.UtcNow;

        var otherSessions = await _db.UserSessions
            .Where(s => s.UserId == auth.UserId && s.Id != auth.SessionId && !s.IsRevoked)
            .ToListAsync();
        foreach (var s in otherSessions) s.IsRevoked = true;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "PASSWORD_CHANGED", "User", auth.UserId.ToString(),
            $"Password updated via PBKDF2 SHA-256. Revoked {otherSessions.Count} other session(s).", ip);

        return Ok(new
        {
            message = "Password updated successfully!",
            revokedOtherSessions = otherSessions.Count
        });
    }

    [HttpPost("forgot-password")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequestDto dto)
    {
        var id = dto.UsernameOrEmail.Trim();
        var ip = _security.GetClientIp(HttpContext);
        var user = await _db.Users.FirstOrDefaultAsync(u =>
            u.Username.ToLower() == id.ToLower() ||
            (u.Email != null && u.Email.ToLower() == id.ToLower()));

        if (user is not null && user.IsActive)
        {
            var rawResetToken = _security.GenerateSecureToken(24);
            user.PasswordResetTokenHash = _security.HashToken(rawResetToken);
            user.PasswordResetExpiresAt = DateTime.UtcNow.AddMinutes(_config.GetValue("Security:PasswordResetMinutes", 30));
            await _db.SaveChangesAsync();

            await _audit.LogAsync(user.Id, user.Username, "PASSWORD_RESET_REQUESTED", "User", user.Id.ToString(),
                "Secure password reset token generated (token never logged).", ip);
        }
        else
        {
            await _audit.LogAsync(null, id, "PASSWORD_RESET_REQUESTED", "User", null,
                "Password reset requested (no matching active account).", ip);
        }

        // Generic response prevents account enumeration
        return Ok(new
        {
            message = "If a matching active account exists, a password reset request has been logged securely."
        });
    }

    [HttpPost("reset-password")]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordRequestDto dto)
    {
        if (dto.NewPassword != dto.ConfirmPassword)
            return BadRequest(new { message = "Passwords do not match." });

        var pwdError = _security.ValidatePasswordPolicy(dto.NewPassword);
        if (pwdError is not null)
            return BadRequest(new { message = pwdError });

        var tokenHash = _security.HashToken(dto.Token.Trim());
        var user = await _db.Users.FirstOrDefaultAsync(u =>
            u.PasswordResetTokenHash == tokenHash &&
            u.PasswordResetExpiresAt != null &&
            u.PasswordResetExpiresAt > DateTime.UtcNow);

        if (user is null)
            return BadRequest(new { message = "Invalid or expired password reset token." });

        var (hash, salt) = _security.HashPassword(dto.NewPassword);
        user.PasswordHash = hash;
        user.PasswordSalt = salt;
        user.PasswordResetTokenHash = null;
        user.PasswordResetExpiresAt = null;
        user.FailedLoginAttempts = 0;
        user.LockoutUntil = null;
        user.UpdatedAt = DateTime.UtcNow;

        var activeSessions = await _db.UserSessions.Where(s => s.UserId == user.Id && !s.IsRevoked).ToListAsync();
        foreach (var s in activeSessions) s.IsRevoked = true;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(user.Id, user.Username, "PASSWORD_RESET_COMPLETED", "User", user.Id.ToString(),
            "Password reset via valid reset token; all existing sessions revoked.", _security.GetClientIp(HttpContext));

        return Ok(new { message = "Password reset successful. Please sign in with your new password." });
    }

    [HttpPatch("preferences")]
    [RequireAuth]
    public async Task<IActionResult> UpdatePreferences([FromBody] UpdatePreferencesRequestDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var user = await _db.Users.Include(u => u.Employee).FirstOrDefaultAsync(u => u.Id == auth.UserId);
        if (user is null) return NotFound(new { message = "User not found." });

        if (dto.Email is not null)
        {
            var email = _security.CleanOptional(dto.Email, 150);
            if (email is not null && !_security.IsValidEmail(email))
                return BadRequest(new { message = "Please enter a valid email address." });
            if (email is not null && await _db.Users.AnyAsync(u => u.Id != user.Id && u.Email != null && u.Email.ToLower() == email.ToLower()))
                return Conflict(new { message = "That email address is already used by another account." });
            user.Email = email;
        }

        if (dto.FullName is not null)
        {
            user.FullName = _security.CleanOptional(dto.FullName, 120);
            if (user.Employee is not null && !string.IsNullOrWhiteSpace(user.FullName))
                user.Employee.FullName = user.FullName;
        }

        if (dto.LoginAlertsEnabled.HasValue) user.LoginAlertsEnabled = dto.LoginAlertsEnabled.Value;
        if (dto.TwoFactorEnabled.HasValue) user.TwoFactorEnabled = dto.TwoFactorEnabled.Value;
        user.UpdatedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(user.Id, user.Username, "PREFERENCES_UPDATED", "User", user.Id.ToString(),
            $"Profile/preferences updated (Alerts={user.LoginAlertsEnabled}, 2FA={user.TwoFactorEnabled}).", _security.GetClientIp(HttpContext));

        return Ok(new
        {
            message = "Profile & preferences saved.",
            fullName = user.FullName,
            email = user.Email,
            loginAlertsEnabled = user.LoginAlertsEnabled,
            twoFactorEnabled = user.TwoFactorEnabled
        });
    }

    [HttpGet("sessions")]
    [RequireAuth]
    public async Task<IActionResult> GetSessions()
    {
        var auth = HttpContext.GetAuthContext()!;
        var now = DateTime.UtcNow;
        var sessions = await _db.UserSessions
            .Where(s => s.UserId == auth.UserId && !s.IsRevoked && s.ExpiresAt > now)
            .OrderByDescending(s => s.LastActivityAt)
            .Select(s => new
            {
                id = s.Id,
                isCurrent = s.Id == auth.SessionId,
                createdAt = s.CreatedAt,
                lastActivityAt = s.LastActivityAt,
                expiresAt = s.ExpiresAt,
                ipAddress = s.IpAddress ?? "Unknown",
                userAgent = s.UserAgent ?? "Browser"
            })
            .ToListAsync();

        return Ok(sessions);
    }

    [HttpDelete("sessions/{id:int}")]
    [RequireAuth]
    public async Task<IActionResult> RevokeSession(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var session = await _db.UserSessions.FirstOrDefaultAsync(s => s.Id == id && s.UserId == auth.UserId);
        if (session is null) return NotFound(new { message = "Session not found." });

        session.IsRevoked = true;
        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "SESSION_REVOKED", "UserSession",
            id.ToString(), $"Revoked session #{id}.", _security.GetClientIp(HttpContext));

        return Ok(new { message = "Session revoked successfully.", revokedCurrent = id == auth.SessionId });
    }

    [HttpGet("activity")]
    [RequireAuth]
    public async Task<IActionResult> GetMyActivity()
    {
        var auth = HttpContext.GetAuthContext()!;
        var logs = await _db.AuditLogs
            .Where(l => l.UserId == auth.UserId || (l.Username != null && l.Username.ToLower() == auth.Username.ToLower()))
            .OrderByDescending(l => l.CreatedAt)
            .Take(100)
            .Select(l => new
            {
                id = l.Id,
                action = l.Action,
                entityType = l.EntityType,
                details = l.Details,
                ipAddress = l.IpAddress,
                createdAt = l.CreatedAt
            })
            .ToListAsync();

        return Ok(logs);
    }
}
