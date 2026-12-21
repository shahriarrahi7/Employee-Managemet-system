using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
public class RolesController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;
    private readonly AuditService _audit;

    public RolesController(HelloBuddyDbContext db, SecurityService security, AuditService audit)
    {
        _db = db;
        _security = security;
        _audit = audit;
    }

    [HttpGet("api/roles")]
    [RequirePermission(AppPermissions.ManageRoles, AppPermissions.ManageUsers, AppPermissions.CreateEmployee)]
    public async Task<IActionResult> GetRoles()
    {
        var roles = await _db.Roles
            .Include(r => r.RolePermissions)
                .ThenInclude(rp => rp.Permission)
            .Include(r => r.UserRoles)
            .OrderBy(r => r.Id)
            .Select(r => new
            {
                id = r.Id,
                name = r.Name,
                description = r.Description,
                isSystem = r.IsSystem,
                userCount = r.UserRoles.Count,
                permissions = r.RolePermissions.Select(rp => new
                {
                    id = rp.Permission.Id,
                    name = rp.Permission.Name,
                    category = rp.Permission.Category
                }).OrderBy(p => p.category).ThenBy(p => p.name).ToList()
            })
            .ToListAsync();

        return Ok(roles);
    }

    [HttpPost("api/roles")]
    [RequirePermission(AppPermissions.ManageRoles)]
    public async Task<IActionResult> CreateRole([FromBody] CreateRoleDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var name = dto.Name.Trim();
        if (await _db.Roles.AnyAsync(r => r.Name.ToLower() == name.ToLower()))
            return Conflict(new { message = $"Role '{name}' already exists." });

        var role = new Role
        {
            Name = name,
            Description = _security.CleanOptional(dto.Description, 250),
            IsSystem = false,
            CreatedAt = DateTime.UtcNow
        };
        _db.Roles.Add(role);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ROLE_CREATED", "Role", role.Id.ToString(),
            $"Created role '{role.Name}'.", _security.GetClientIp(HttpContext));

        return StatusCode(StatusCodes.Status201Created, new { message = $"Role '{role.Name}' created.", id = role.Id, name = role.Name });
    }

    [HttpPut("api/roles/{id:int}")]
    [RequirePermission(AppPermissions.ManageRoles)]
    public async Task<IActionResult> UpdateRole(int id, [FromBody] UpdateRoleDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var role = await _db.Roles.FindAsync(id);
        if (role is null) return NotFound(new { message = "Role not found." });

        var name = dto.Name.Trim();
        if (role.IsSystem && !role.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            return BadRequest(new { message = "System role names cannot be renamed." });

        if (await _db.Roles.AnyAsync(r => r.Id != id && r.Name.ToLower() == name.ToLower()))
            return Conflict(new { message = $"Role '{name}' already exists." });

        role.Name = name;
        role.Description = _security.CleanOptional(dto.Description, 250);
        role.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ROLE_UPDATED", "Role", id.ToString(),
            $"Updated role '{role.Name}'.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Role '{role.Name}' updated." });
    }

    [HttpGet("api/permissions")]
    [RequirePermission(AppPermissions.ManageRoles, AppPermissions.ManageUsers)]
    public async Task<IActionResult> GetPermissions()
    {
        var perms = await _db.Permissions
            .OrderBy(p => p.Category).ThenBy(p => p.Name)
            .Select(p => new { id = p.Id, name = p.Name, category = p.Category, description = p.Description })
            .ToListAsync();

        return Ok(perms);
    }

    [HttpPut("api/roles/{id:int}/permissions")]
    [RequirePermission(AppPermissions.ManageRoles)]
    public async Task<IActionResult> UpdateRolePermissions(int id, [FromBody] UpdateRolePermissionsDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var role = await _db.Roles.Include(r => r.RolePermissions).FirstOrDefaultAsync(r => r.Id == id);
        if (role is null) return NotFound(new { message = "Role not found." });

        if (role.Name == SystemRoles.SuperAdmin)
            return BadRequest(new { message = "Super Admin always retains all permissions." });

        var validIds = await _db.Permissions
            .Where(p => dto.PermissionIds.Contains(p.Id))
            .Select(p => p.Id)
            .ToListAsync();

        await using var tx = await _db.Database.BeginTransactionAsync();
        _db.RolePermissions.RemoveRange(role.RolePermissions);
        foreach (var pid in validIds.Distinct())
        {
            _db.RolePermissions.Add(new RolePermission { RoleId = id, PermissionId = pid });
        }
        role.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ROLE_PERMISSIONS_UPDATED", "Role", id.ToString(),
            $"Assigned {validIds.Count} permission(s) to role '{role.Name}'.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Permissions updated for '{role.Name}' ({validIds.Count} assigned)." });
    }

    [HttpPut("api/users/{id:int}/roles")]
    [RequirePermission(AppPermissions.ManageRoles, AppPermissions.ManageUsers)]
    public async Task<IActionResult> AssignUserRoles(int id, [FromBody] UpdateUserRolesDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (dto.RoleIds is null || dto.RoleIds.Count == 0)
            return BadRequest(new { message = "At least one role must be assigned." });

        var user = await _db.Users.Include(u => u.UserRoles).FirstOrDefaultAsync(u => u.Id == id);
        if (user is null) return NotFound(new { message = "User not found." });

        var roles = await _db.Roles.Where(r => dto.RoleIds.Contains(r.Id)).ToListAsync();
        if (roles.Count == 0)
            return BadRequest(new { message = "No valid role IDs provided." });

        if (user.Id == auth.UserId && !roles.Any(r => r.Name == SystemRoles.SuperAdmin) && auth.IsSuperAdmin)
            return BadRequest(new { message = "You cannot remove Super Admin from your own account." });

        await using var tx = await _db.Database.BeginTransactionAsync();
        _db.UserRoles.RemoveRange(user.UserRoles);
        foreach (var r in roles)
        {
            _db.UserRoles.Add(new UserRole { UserId = user.Id, RoleId = r.Id, AssignedAt = DateTime.UtcNow });
        }
        user.LegacyRole = roles.First().Name;
        user.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "USER_ROLES_UPDATED", "User", user.Id.ToString(),
            $"Assigned roles [{string.Join(", ", roles.Select(r => r.Name))}] to '{user.Username}'.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Updated roles for '{user.Username}'.", roles = roles.Select(r => r.Name).ToList() });
    }
}
