using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/employees")]
public class EmployeesController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;
    private readonly AuditService _audit;
    private readonly LeaveService _leaves;

    public EmployeesController(HelloBuddyDbContext db, SecurityService security, AuditService audit, LeaveService leaves)
    {
        _db = db;
        _security = security;
        _audit = audit;
        _leaves = leaves;
    }

    [HttpGet]
    [RequirePermission(AppPermissions.ViewEmployees)]
    public async Task<IActionResult> GetAll(
        [FromQuery] string? search,
        [FromQuery] int? departmentId,
        [FromQuery] string? status,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20)
    {
        var auth = HttpContext.GetAuthContext()!;
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 100);

        var query = _db.Employees
            .Include(e => e.Department)
            .Include(e => e.Designation)
            .Include(e => e.User)
            .AsQueryable();

        // Department Managers without global HR/Admin role are scoped to their own department
        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
        {
            query = query.Where(e => e.DepartmentId == auth.EmployeeDepartmentId.Value);
        }

        if (departmentId.HasValue)
            query = query.Where(e => e.DepartmentId == departmentId.Value);

        if (!string.IsNullOrWhiteSpace(status))
        {
            if (status.Equals("Active", StringComparison.OrdinalIgnoreCase))
                query = query.Where(e => e.IsActive);
            else if (status.Equals("Inactive", StringComparison.OrdinalIgnoreCase))
                query = query.Where(e => !e.IsActive);
            else
                query = query.Where(e => e.EmploymentStatus.ToLower() == status.Trim().ToLower());
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLower();
            query = query.Where(e =>
                e.FullName.ToLower().Contains(term) ||
                e.EmployeeCode.ToLower().Contains(term) ||
                e.Email.ToLower().Contains(term) ||
                e.Department.Name.ToLower().Contains(term));
        }

        var total = await query.CountAsync();
        var items = await query
            .OrderByDescending(e => e.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(e => new
            {
                id = e.Id,
                employeeCode = e.EmployeeCode,
                fullName = e.FullName,
                email = e.Email,
                phone = e.Phone,
                address = e.Address,
                departmentId = e.DepartmentId,
                departmentName = e.Department.Name,
                designationId = e.DesignationId,
                designationTitle = e.Designation != null ? e.Designation.Title : null,
                userId = e.UserId,
                username = e.User != null ? e.User.Username : null,
                joiningDate = e.JoiningDate,
                employmentStatus = e.EmploymentStatus,
                isActive = e.IsActive,
                createdAt = e.CreatedAt
            })
            .ToListAsync();

        return Ok(new { total, page, pageSize, totalPages = (int)Math.Ceiling(total / (double)pageSize), items });
    }

    [HttpGet("{id:int}")]
    [RequireAuth]
    public async Task<IActionResult> GetById(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var emp = await _db.Employees
            .Include(e => e.Department)
            .Include(e => e.Designation)
            .Include(e => e.User)
            .FirstOrDefaultAsync(e => e.Id == id);

        if (emp is null) return NotFound(new { message = "Employee not found." });

        bool isSelf = auth.EmployeeId == emp.Id;
        bool isScopedDept = auth.IsDepartmentManager && auth.EmployeeDepartmentId == emp.DepartmentId;
        if (!isSelf && !auth.HasPermission(AppPermissions.ViewEmployees))
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You cannot view another employee's record." });
        if (!isSelf && auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && !isScopedDept)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You can only view employees in your department." });

        return Ok(new
        {
            id = emp.Id,
            employeeCode = emp.EmployeeCode,
            fullName = emp.FullName,
            email = emp.Email,
            phone = emp.Phone,
            address = emp.Address,
            departmentId = emp.DepartmentId,
            departmentName = emp.Department.Name,
            designationId = emp.DesignationId,
            designationTitle = emp.Designation?.Title,
            userId = emp.UserId,
            username = emp.User?.Username,
            joiningDate = emp.JoiningDate,
            employmentStatus = emp.EmploymentStatus,
            isActive = emp.IsActive,
            createdAt = emp.CreatedAt,
            updatedAt = emp.UpdatedAt
        });
    }

    [HttpPost]
    [RequirePermission(AppPermissions.CreateEmployee)]
    public async Task<IActionResult> Create([FromBody] CreateEmployeeDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var email = dto.Email.Trim();

        if (!_security.IsValidEmail(email))
            return BadRequest(new { message = "Please enter a valid email address." });

        if (await _db.Employees.AnyAsync(e => e.Email.ToLower() == email.ToLower()))
            return Conflict(new { message = "An employee with this email address already exists." });

        var dept = await _db.Departments.FirstOrDefaultAsync(d => d.Id == dto.DepartmentId && d.IsActive);
        if (dept is null)
            return BadRequest(new { message = "Invalid or inactive department ID." });

        if (dto.DesignationId.HasValue && !await _db.Designations.AnyAsync(d => d.Id == dto.DesignationId.Value))
            return BadRequest(new { message = "Invalid designation ID." });

        var allowedStatuses = new[] { "Active", "Inactive", "OnLeave", "Terminated" };
        var status = allowedStatuses.Contains(dto.EmploymentStatus ?? "Active", StringComparer.OrdinalIgnoreCase)
            ? dto.EmploymentStatus ?? "Active"
            : "Active";

        await using var tx = await _db.Database.BeginTransactionAsync();

        int? linkedUserId = null;
        if (dto.CreateUserAccount)
        {
            if (string.IsNullOrWhiteSpace(dto.Username) || dto.Username.Trim().Length < 3)
                return BadRequest(new { message = "Username (min 3 characters) is required when creating a login account." });

            var pwdErr = _security.ValidatePasswordPolicy(dto.Password);
            if (pwdErr is not null)
                return BadRequest(new { message = pwdErr });

            var username = dto.Username.Trim();
            if (await _db.Users.AnyAsync(u => u.Username.ToLower() == username.ToLower()))
                return Conflict(new { message = $"Username '{username}' already exists." });

            if (await _db.Users.AnyAsync(u => u.Email != null && u.Email.ToLower() == email.ToLower()))
                return Conflict(new { message = $"Email '{email}' is already linked to a user account." });

            // Prevent non-SuperAdmin from creating Super Admin login
            var targetRoleName = string.IsNullOrWhiteSpace(dto.RoleName) ? SystemRoles.Employee : dto.RoleName.Trim();
            if (targetRoleName.Equals(SystemRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase) && !auth.IsSuperAdmin)
                return StatusCode(StatusCodes.Status403Forbidden, new { message = "Only Super Admin can create Super Admin accounts." });

            var role = await _db.Roles.FirstOrDefaultAsync(r => r.Name.ToLower() == targetRoleName.ToLower())
                       ?? await _db.Roles.FirstAsync(r => r.Name == SystemRoles.Employee);

            var (hash, salt) = _security.HashPassword(dto.Password!);
            var user = new User
            {
                Username = username,
                FullName = dto.FullName.Trim(),
                Email = email,
                PasswordHash = hash,
                PasswordSalt = salt,
                LegacyRole = role.Name,
                IsActive = status != "Inactive" && status != "Terminated",
                CreatedAt = DateTime.UtcNow
            };
            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            _db.UserRoles.Add(new UserRole { UserId = user.Id, RoleId = role.Id, AssignedAt = DateTime.UtcNow });
            linkedUserId = user.Id;
        }

        var empCode = await DatabaseInitializer.GenerateNextEmployeeCodeAsync(_db);
        var employee = new Employee
        {
            EmployeeCode = empCode,
            FullName = dto.FullName.Trim(),
            Email = email,
            Phone = _security.CleanOptional(dto.Phone, 30),
            Address = _security.CleanOptional(dto.Address, 300),
            DepartmentId = dto.DepartmentId,
            DesignationId = dto.DesignationId,
            UserId = linkedUserId,
            JoiningDate = dto.JoiningDate ?? DateOnly.FromDateTime(DateTime.UtcNow),
            EmploymentStatus = status,
            IsActive = status != "Inactive" && status != "Terminated",
            CreatedAt = DateTime.UtcNow
        };
        _db.Employees.Add(employee);
        await _db.SaveChangesAsync();

        await _leaves.EnsureBalancesForEmployeeAsync(employee.Id, DateTime.UtcNow.Year);
        await tx.CommitAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "EMPLOYEE_CREATED", "Employee", employee.Id.ToString(),
            $"Created {employee.EmployeeCode} ({employee.FullName}) in {dept.Name}.", _security.GetClientIp(HttpContext));

        return CreatedAtAction(nameof(GetById), new { id = employee.Id }, new
        {
            message = $"Employee {employee.EmployeeCode} created successfully!",
            id = employee.Id,
            employeeCode = employee.EmployeeCode,
            fullName = employee.FullName,
            email = employee.Email,
            departmentId = employee.DepartmentId,
            departmentName = dept.Name,
            employmentStatus = employee.EmploymentStatus,
            isActive = employee.IsActive
        });
    }

    [HttpPut("{id:int}")]
    [RequirePermission(AppPermissions.UpdateEmployee)]
    public async Task<IActionResult> Update(int id, [FromBody] UpdateEmployeeDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var emp = await _db.Employees.Include(e => e.User).FirstOrDefaultAsync(e => e.Id == id);
        if (emp is null) return NotFound(new { message = "Employee not found." });

        var email = dto.Email.Trim();
        if (await _db.Employees.AnyAsync(e => e.Id != id && e.Email.ToLower() == email.ToLower()))
            return Conflict(new { message = "Email is already used by another employee." });

        if (!await _db.Departments.AnyAsync(d => d.Id == dto.DepartmentId))
            return BadRequest(new { message = "Invalid department ID." });

        if (dto.DesignationId.HasValue && !await _db.Designations.AnyAsync(d => d.Id == dto.DesignationId.Value))
            return BadRequest(new { message = "Invalid designation ID." });

        emp.FullName = dto.FullName.Trim();
        emp.Email = email;
        emp.Phone = _security.CleanOptional(dto.Phone, 30);
        emp.Address = _security.CleanOptional(dto.Address, 300);
        emp.DepartmentId = dto.DepartmentId;
        emp.DesignationId = dto.DesignationId;
        if (dto.JoiningDate.HasValue) emp.JoiningDate = dto.JoiningDate.Value;
        if (!string.IsNullOrWhiteSpace(dto.EmploymentStatus))
            emp.EmploymentStatus = dto.EmploymentStatus.Trim();
        emp.UpdatedAt = DateTime.UtcNow;

        if (emp.User is not null)
        {
            emp.User.FullName = emp.FullName;
            emp.User.Email = email;
            emp.User.UpdatedAt = DateTime.UtcNow;
        }

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "EMPLOYEE_UPDATED", "Employee", id.ToString(),
            $"Updated employee {emp.EmployeeCode} ({emp.FullName}).", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Employee {emp.EmployeeCode} updated successfully." });
    }

    [HttpPatch("{id:int}/status")]
    [RequirePermission(AppPermissions.UpdateEmployee)]
    public async Task<IActionResult> UpdateStatus(int id, [FromBody] UpdateEmployeeStatusDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var emp = await _db.Employees.Include(e => e.User).FirstOrDefaultAsync(e => e.Id == id);
        if (emp is null) return NotFound(new { message = "Employee not found." });

        if (!dto.IsActive && emp.UserId == auth.UserId)
            return BadRequest(new { message = "You cannot deactivate your own active account." });

        emp.IsActive = dto.IsActive;
        emp.EmploymentStatus = !string.IsNullOrWhiteSpace(dto.EmploymentStatus)
            ? dto.EmploymentStatus.Trim()
            : (dto.IsActive ? "Active" : "Inactive");
        emp.UpdatedAt = DateTime.UtcNow;

        if (emp.User is not null)
        {
            emp.User.IsActive = dto.IsActive;
            emp.User.UpdatedAt = DateTime.UtcNow;

            if (!dto.IsActive)
            {
                var activeSessions = await _db.UserSessions.Where(s => s.UserId == emp.User.Id && !s.IsRevoked).ToListAsync();
                foreach (var s in activeSessions) s.IsRevoked = true;
            }
        }

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, dto.IsActive ? "EMPLOYEE_ACTIVATED" : "EMPLOYEE_DEACTIVATED",
            "Employee", id.ToString(), $"Employee {emp.EmployeeCode} status set to {emp.EmploymentStatus}.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Employee {emp.EmployeeCode} is now {emp.EmploymentStatus}." });
    }
}
