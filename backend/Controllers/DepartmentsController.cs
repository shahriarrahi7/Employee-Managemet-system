using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/departments")]
public class DepartmentsController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;
    private readonly AuditService _audit;

    public DepartmentsController(HelloBuddyDbContext db, SecurityService security, AuditService audit)
    {
        _db = db;
        _security = security;
        _audit = audit;
    }

    [HttpGet]
    [RequireAuth]
    public async Task<IActionResult> GetAll([FromQuery] string? search, [FromQuery] bool includeInactive = false)
    {
        var query = _db.Departments
            .Include(d => d.ManagerUser)
            .Include(d => d.Employees)
            .AsQueryable();

        if (!includeInactive)
            query = query.Where(d => d.IsActive);

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLower();
            query = query.Where(d => d.Name.ToLower().Contains(term) || d.Code.ToLower().Contains(term));
        }

        var items = await query
            .OrderBy(d => d.Name)
            .Select(d => new
            {
                id = d.Id,
                name = d.Name,
                code = d.Code,
                description = d.Description,
                managerUserId = d.ManagerUserId,
                managerName = d.ManagerUser != null ? (d.ManagerUser.FullName ?? d.ManagerUser.Username) : null,
                employeeCount = d.Employees.Count(e => e.IsActive),
                totalEmployeeCount = d.Employees.Count,
                isActive = d.IsActive,
                createdAt = d.CreatedAt
            })
            .ToListAsync();

        return Ok(items);
    }

    [HttpGet("designations")]
    [RequireAuth]
    public async Task<IActionResult> GetDesignations([FromQuery] int? departmentId)
    {
        var query = _db.Designations.Where(d => d.IsActive).AsQueryable();
        if (departmentId.HasValue)
            query = query.Where(d => d.DepartmentId == departmentId.Value || d.DepartmentId == null);

        var items = await query
            .OrderBy(d => d.Title)
            .Select(d => new { id = d.Id, title = d.Title, departmentId = d.DepartmentId, level = d.Level })
            .ToListAsync();

        return Ok(items);
    }

    [HttpPost("designations")]
    [RequirePermission(AppPermissions.ManageDepartments)]
    public async Task<IActionResult> CreateDesignation([FromBody] CreateDesignationDto dto)
    {
        var title = dto.Title.Trim();
        if (await _db.Designations.AnyAsync(d => d.Title.ToLower() == title.ToLower()))
            return Conflict(new { message = $"Designation '{title}' already exists." });

        var desig = new Designation
        {
            Title = title,
            DepartmentId = dto.DepartmentId,
            Level = _security.CleanOptional(dto.Level, 40),
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        };
        _db.Designations.Add(desig);
        await _db.SaveChangesAsync();
        return StatusCode(StatusCodes.Status201Created, new { message = "Designation created.", id = desig.Id, title = desig.Title });
    }

    [HttpGet("{id:int}")]
    [RequireAuth]
    public async Task<IActionResult> GetById(int id)
    {
        var dept = await _db.Departments
            .Include(d => d.ManagerUser)
            .Include(d => d.Employees.Where(e => e.IsActive))
                .ThenInclude(e => e.Designation)
            .FirstOrDefaultAsync(d => d.Id == id);

        if (dept is null) return NotFound(new { message = "Department not found." });

        return Ok(new
        {
            id = dept.Id,
            name = dept.Name,
            code = dept.Code,
            description = dept.Description,
            managerUserId = dept.ManagerUserId,
            managerName = dept.ManagerUser?.FullName ?? dept.ManagerUser?.Username,
            isActive = dept.IsActive,
            employees = dept.Employees.Select(e => new
            {
                id = e.Id,
                employeeCode = e.EmployeeCode,
                fullName = e.FullName,
                email = e.Email,
                designation = e.Designation?.Title,
                employmentStatus = e.EmploymentStatus
            })
        });
    }

    [HttpPost]
    [RequirePermission(AppPermissions.ManageDepartments)]
    public async Task<IActionResult> Create([FromBody] CreateDepartmentDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var name = dto.Name.Trim();
        var code = dto.Code.Trim().ToUpperInvariant();

        if (await _db.Departments.AnyAsync(d => d.Name.ToLower() == name.ToLower()))
            return Conflict(new { message = $"Department '{name}' already exists." });
        if (await _db.Departments.AnyAsync(d => d.Code.ToLower() == code.ToLower()))
            return Conflict(new { message = $"Department code '{code}' already exists." });

        if (dto.ManagerUserId.HasValue && !await _db.Users.AnyAsync(u => u.Id == dto.ManagerUserId.Value))
            return BadRequest(new { message = "Selected manager user does not exist." });

        var dept = new Department
        {
            Name = name,
            Code = code,
            Description = _security.CleanOptional(dto.Description, 300),
            ManagerUserId = dto.ManagerUserId,
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        };
        _db.Departments.Add(dept);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "DEPARTMENT_CREATED", "Department", dept.Id.ToString(),
            $"Created department '{dept.Name}' ({dept.Code}).", _security.GetClientIp(HttpContext));

        return CreatedAtAction(nameof(GetById), new { id = dept.Id }, new
        {
            message = $"Department '{dept.Name}' created.",
            id = dept.Id,
            name = dept.Name,
            code = dept.Code
        });
    }

    [HttpPut("{id:int}")]
    [RequirePermission(AppPermissions.ManageDepartments)]
    public async Task<IActionResult> Update(int id, [FromBody] UpdateDepartmentDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var dept = await _db.Departments.Include(d => d.Employees).FirstOrDefaultAsync(d => d.Id == id);
        if (dept is null) return NotFound(new { message = "Department not found." });

        var name = dto.Name.Trim();
        var code = dto.Code.Trim().ToUpperInvariant();

        if (await _db.Departments.AnyAsync(d => d.Id != id && d.Name.ToLower() == name.ToLower()))
            return Conflict(new { message = $"Department '{name}' already exists." });
        if (await _db.Departments.AnyAsync(d => d.Id != id && d.Code.ToLower() == code.ToLower()))
            return Conflict(new { message = $"Department code '{code}' already exists." });

        if (!dto.IsActive && dept.Employees.Any(e => e.IsActive))
            return BadRequest(new { message = "Cannot deactivate department while active employees are assigned to it." });

        dept.Name = name;
        dept.Code = code;
        dept.Description = _security.CleanOptional(dto.Description, 300);
        dept.ManagerUserId = dto.ManagerUserId;
        dept.IsActive = dto.IsActive;
        dept.UpdatedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "DEPARTMENT_UPDATED", "Department", id.ToString(),
            $"Updated department '{dept.Name}' (Active={dept.IsActive}).", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Department '{dept.Name}' updated." });
    }

    [HttpDelete("{id:int}")]
    [RequirePermission(AppPermissions.ManageDepartments)]
    public async Task<IActionResult> Delete(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var dept = await _db.Departments.Include(d => d.Employees).FirstOrDefaultAsync(d => d.Id == id);
        if (dept is null) return NotFound(new { message = "Department not found." });

        if (dept.Employees.Any())
            return BadRequest(new { message = $"Cannot deactivate/delete '{dept.Name}' because {dept.Employees.Count} employee(s) are assigned to it. Reassign them first." });

        dept.IsActive = false;
        dept.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "DEPARTMENT_DEACTIVATED", "Department", id.ToString(),
            $"Deactivated department '{dept.Name}'.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Department '{dept.Name}' deactivated successfully." });
    }
}
