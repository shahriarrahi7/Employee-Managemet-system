using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
public class AdminController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;
    private readonly AuditService _audit;

    public AdminController(HelloBuddyDbContext db, SecurityService security, AuditService audit)
    {
        _db = db;
        _security = security;
        _audit = audit;
    }

    [HttpGet("api/health")]
    public async Task<IActionResult> Health()
    {
        try
        {
            var canConnect = await _db.Database.CanConnectAsync();
            if (!canConnect)
                return StatusCode(503, new { status = "Disconnected", mode = "mssql", message = "Cannot connect to SQL Server." });

            var conn = _db.Database.GetDbConnection();
            var users = await _db.Users.CountAsync();
            var employees = await _db.Employees.CountAsync();
            var activeSessions = await _db.UserSessions.CountAsync(s => !s.IsRevoked && s.ExpiresAt > DateTime.UtcNow);
            return Ok(new
            {
                status = "Connected",
                mode = "mssql",
                server = conn.DataSource,
                database = conn.Database,
                registeredUsersCount = users,
                employeesCount = employees,
                activeSessionsCount = activeSessions
            });
        }
        catch (Exception ex)
        {
            return StatusCode(503, new { status = "Disconnected", mode = "mssql", message = ex.Message });
        }
    }

    [HttpGet("api/admin/users")]
    [RequirePermission(AppPermissions.ManageUsers)]
    public async Task<IActionResult> GetUsers()
    {
        var now = DateTime.UtcNow;
        var users = await _db.Users
            .Include(u => u.UserRoles).ThenInclude(ur => ur.Role)
            .Include(u => u.Employee)
            .OrderByDescending(u => u.Id)
            .ToListAsync();

        var list = users.Select(u =>
        {
            var roles = u.UserRoles.Select(ur => ur.Role.Name).ToList();
            if (roles.Count == 0) roles.Add(u.LegacyRole);
            return new
            {
                id = u.Id,
                username = u.Username,
                fullName = u.FullName,
                email = u.Email,
                role = roles.First(),
                roles,
                roleIds = u.UserRoles.Select(ur => ur.RoleId).ToList(),
                employeeCode = u.Employee?.EmployeeCode,
                isActive = u.IsActive,
                failedLoginAttempts = u.FailedLoginAttempts,
                lockoutUntil = u.LockoutUntil,
                isLocked = u.LockoutUntil.HasValue && u.LockoutUntil.Value > now,
                lastLoginAt = u.LastLoginAt,
                createdAt = u.CreatedAt
            };
        }).ToList();

        return Ok(list);
    }

    [HttpPost("api/admin/users")]
    [RequirePermission(AppPermissions.ManageUsers)]
    public async Task<IActionResult> CreateUser([FromBody] AdminCreateUserDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var confirm = dto.ConfirmPassword ?? dto.Password;
        if (dto.Password != confirm)
            return BadRequest(new { message = "Passwords do not match." });

        var pwdErr = _security.ValidatePasswordPolicy(dto.Password);
        if (pwdErr is not null)
            return BadRequest(new { message = pwdErr });

        var username = dto.Username.Trim();
        var email = _security.CleanOptional(dto.Email, 150);
        if (email is not null && !_security.IsValidEmail(email))
            return BadRequest(new { message = "Please enter a valid email address." });

        if (await _db.Users.AnyAsync(u => u.Username.ToLower() == username.ToLower()))
            return Conflict(new { message = $"Username '{username}' already exists." });
        if (email is not null && await _db.Users.AnyAsync(u => u.Email != null && u.Email.ToLower() == email.ToLower()))
            return Conflict(new { message = $"Email '{email}' is already registered." });

        var requestedRole = string.IsNullOrWhiteSpace(dto.Role) ? SystemRoles.Employee : dto.Role.Trim();
        if (requestedRole.Equals("admin", StringComparison.OrdinalIgnoreCase)) requestedRole = SystemRoles.SuperAdmin;
        if (requestedRole.Equals("user", StringComparison.OrdinalIgnoreCase)) requestedRole = SystemRoles.Employee;

        if (requestedRole.Equals(SystemRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) && !auth.IsSuperAdmin)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "Only Super Admin can create Super Admin accounts." });

        var role = await _db.Roles.FirstOrDefaultAsync(r => r.Name.ToLower() == requestedRole.ToLower())
                   ?? await _db.Roles.FirstAsync(r => r.Name == SystemRoles.Employee);

        var (hash, salt) = _security.HashPassword(dto.Password);
        var user = new User
        {
            Username = username,
            FullName = _security.CleanOptional(dto.FullName, 120) ?? username,
            Email = email,
            PasswordHash = hash,
            PasswordSalt = salt,
            LegacyRole = role.Name,
            IsActive = dto.IsActive ?? true,
            CreatedAt = DateTime.UtcNow
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        _db.UserRoles.Add(new UserRole { UserId = user.Id, RoleId = role.Id, AssignedAt = DateTime.UtcNow });
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ADMIN_CREATE_USER", "User", user.Id.ToString(),
            $"Created user '{user.Username}' with role '{role.Name}'.", _security.GetClientIp(HttpContext));

        return StatusCode(StatusCodes.Status201Created, new
        {
            message = $"Saved '{user.Username}' ({role.Name}) to HelloBuddyDB!",
            user = new { id = user.Id, username = user.Username, fullName = user.FullName, email = user.Email, role = role.Name, isActive = user.IsActive, createdAt = user.CreatedAt }
        });
    }

    [HttpPut("api/admin/users/{id:int}")]
    [RequirePermission(AppPermissions.ManageUsers)]
    public async Task<IActionResult> UpdateUser(int id, [FromBody] AdminUpdateUserDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var user = await _db.Users.Include(u => u.UserRoles).FirstOrDefaultAsync(u => u.Id == id);
        if (user is null) return NotFound(new { message = "User not found." });

        bool isActive = dto.IsActive ?? user.IsActive;
        if (id == auth.UserId && !isActive)
            return BadRequest(new { message = "You cannot disable your own account." });

        if (dto.Email is not null)
        {
            var email = _security.CleanOptional(dto.Email, 150);
            if (email is not null && !_security.IsValidEmail(email))
                return BadRequest(new { message = "Please enter a valid email address." });
            if (email is not null && await _db.Users.AnyAsync(u => u.Id != id && u.Email != null && u.Email.ToLower() == email.ToLower()))
                return Conflict(new { message = "Email already used by another user." });
            user.Email = email;
        }

        if (dto.FullName is not null) user.FullName = _security.CleanOptional(dto.FullName, 120);
        user.IsActive = isActive;
        user.UpdatedAt = DateTime.UtcNow;

        if (!string.IsNullOrWhiteSpace(dto.Role))
        {
            var roleName = dto.Role.Trim();
            if (roleName.Equals("admin", StringComparison.OrdinalIgnoreCase)) roleName = SystemRoles.SuperAdmin;
            if (roleName.Equals("user", StringComparison.OrdinalIgnoreCase)) roleName = SystemRoles.Employee;

            var role = await _db.Roles.FirstOrDefaultAsync(r => r.Name.ToLower() == roleName.ToLower());
            if (role is not null)
            {
                if (id == auth.UserId && auth.IsSuperAdmin && role.Name != SystemRoles.SuperAdmin)
                    return BadRequest(new { message = "You cannot demote your own Super Admin account." });

                _db.UserRoles.RemoveRange(user.UserRoles);
                _db.UserRoles.Add(new UserRole { UserId = user.Id, RoleId = role.Id, AssignedAt = DateTime.UtcNow });
                user.LegacyRole = role.Name;
            }
        }

        if (!isActive)
        {
            var activeSessions = await _db.UserSessions.Where(s => s.UserId == id && !s.IsRevoked).ToListAsync();
            foreach (var s in activeSessions) s.IsRevoked = true;
        }

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "ADMIN_UPDATE_USER", "User", id.ToString(),
            $"Updated user '{user.Username}' (Active={isActive}, Role={user.LegacyRole}).", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Updated '{user.Username}'." });
    }

    [HttpPatch("api/admin/users/{id:int}/reset-password")]
    [RequirePermission(AppPermissions.ManageUsers)]
    public async Task<IActionResult> ResetPassword(int id, [FromBody] AdminResetPasswordDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var pwdErr = _security.ValidatePasswordPolicy(dto.NewPassword);
        if (pwdErr is not null) return BadRequest(new { message = pwdErr });

        var user = await _db.Users.FindAsync(id);
        if (user is null) return NotFound(new { message = "User not found." });

        var (hash, salt) = _security.HashPassword(dto.NewPassword);
        user.PasswordHash = hash;
        user.PasswordSalt = salt;
        user.FailedLoginAttempts = 0;
        user.LockoutUntil = null;
        user.UpdatedAt = DateTime.UtcNow;

        var sessions = await _db.UserSessions
            .Where(s => s.UserId == id && !s.IsRevoked && (id != auth.UserId || s.Id != auth.SessionId))
            .ToListAsync();
        foreach (var s in sessions) s.IsRevoked = true;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "ADMIN_RESET_PASSWORD", "User", id.ToString(),
            $"Reset password and cleared lockout for '{user.Username}'.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Password reset successfully for '{user.Username}'." });
    }

    [HttpPatch("api/admin/users/{id:int}/unlock")]
    [RequirePermission(AppPermissions.ManageUsers)]
    public async Task<IActionResult> UnlockUser(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var user = await _db.Users.FindAsync(id);
        if (user is null) return NotFound(new { message = "User not found." });

        user.FailedLoginAttempts = 0;
        user.LockoutUntil = null;
        user.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ADMIN_UNLOCK_USER", "User", id.ToString(),
            $"Unlocked account '{user.Username}'.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Account '{user.Username}' unlocked." });
    }

    [HttpGet("api/admin/audit-logs")]
    [RequirePermission(AppPermissions.ViewAuditLogs)]
    public async Task<IActionResult> GetAuditLogs([FromQuery] string? action, [FromQuery] int limit = 100)
    {
        limit = Math.Clamp(limit, 10, 300);
        var query = _db.AuditLogs.AsQueryable();
        if (!string.IsNullOrWhiteSpace(action))
            query = query.Where(l => l.Action.ToLower().Contains(action.Trim().ToLower()));

        var logs = await query
            .OrderByDescending(l => l.CreatedAt)
            .Take(limit)
            .Select(l => new
            {
                id = l.Id,
                userId = l.UserId,
                username = l.Username ?? "system",
                action = l.Action,
                entityType = l.EntityType,
                entityId = l.EntityId,
                details = l.Details ?? "",
                ipAddress = l.IpAddress ?? "",
                createdAt = l.CreatedAt
            })
            .ToListAsync();

        return Ok(logs);
    }

    [HttpPost("api/admin/sessions/cleanup")]
    [RequirePermission(AppPermissions.ManageUsers)]
    public async Task<IActionResult> CleanupSessions()
    {
        var auth = HttpContext.GetAuthContext()!;
        var now = DateTime.UtcNow;
        var expired = await _db.UserSessions.Where(s => s.IsRevoked || s.ExpiresAt <= now).ToListAsync();
        var count = expired.Count;
        if (count > 0)
        {
            _db.UserSessions.RemoveRange(expired);
            await _db.SaveChangesAsync();
        }
        await _audit.LogAsync(auth.UserId, auth.Username, "SESSIONS_CLEANED", "UserSession", null,
            $"Purged {count} expired/revoked session(s).", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Purged {count} expired/revoked session(s).", purgedCount = count });
    }
}
