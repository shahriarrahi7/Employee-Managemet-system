using System.Text;
using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/reports")]
[RequirePermission(AppPermissions.ViewReports)]
public class ReportsController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;

    public ReportsController(HelloBuddyDbContext db, SecurityService security)
    {
        _db = db;
        _security = security;
    }

    [HttpGet("employees")]
    public async Task<IActionResult> EmployeeReport(
        [FromQuery] int? departmentId,
        [FromQuery] string? status,
        [FromQuery] string? format = "json")
    {
        var auth = HttpContext.GetAuthContext()!;
        var query = _db.Employees
            .Include(e => e.Department)
            .Include(e => e.Designation)
            .AsQueryable();

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
            query = query.Where(e => e.DepartmentId == auth.EmployeeDepartmentId.Value);

        if (departmentId.HasValue) query = query.Where(e => e.DepartmentId == departmentId.Value);
        if (!string.IsNullOrWhiteSpace(status))
        {
            if (status.Equals("Active", StringComparison.OrdinalIgnoreCase)) query = query.Where(e => e.IsActive);
            else if (status.Equals("Inactive", StringComparison.OrdinalIgnoreCase)) query = query.Where(e => !e.IsActive);
            else query = query.Where(e => e.EmploymentStatus.ToLower() == status.Trim().ToLower());
        }

        var rows = await query
            .OrderBy(e => e.Department.Name).ThenBy(e => e.EmployeeCode)
            .Select(e => new
            {
                e.EmployeeCode,
                e.FullName,
                e.Email,
                Phone = e.Phone ?? "",
                Department = e.Department.Name,
                Designation = e.Designation != null ? e.Designation.Title : "",
                JoiningDate = e.JoiningDate.ToString("yyyy-MM-dd"),
                Status = e.EmploymentStatus,
                Active = e.IsActive ? "Yes" : "No"
            })
            .ToListAsync();

        if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
        {
            var sb = new StringBuilder();
            sb.AppendLine("EmployeeCode,FullName,Email,Phone,Department,Designation,JoiningDate,Status,Active");
            foreach (var r in rows)
            {
                sb.AppendLine(string.Join(",",
                    _security.EscapeCsvCell(r.EmployeeCode),
                    _security.EscapeCsvCell(r.FullName),
                    _security.EscapeCsvCell(r.Email),
                    _security.EscapeCsvCell(r.Phone),
                    _security.EscapeCsvCell(r.Department),
                    _security.EscapeCsvCell(r.Designation),
                    _security.EscapeCsvCell(r.JoiningDate),
                    _security.EscapeCsvCell(r.Status),
                    _security.EscapeCsvCell(r.Active)));
            }
            return File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"employees_report_{DateTime.UtcNow:yyyyMMdd}.csv");
        }

        return Ok(new { report = "Employees", generatedAt = DateTime.UtcNow, count = rows.Count, rows });
    }

    [HttpGet("attendance")]
    public async Task<IActionResult> AttendanceReport(
        [FromQuery] DateOnly? from,
        [FromQuery] DateOnly? to,
        [FromQuery] int? departmentId,
        [FromQuery] string? status,
        [FromQuery] string? format = "json")
    {
        var auth = HttpContext.GetAuthContext()!;
        var query = _db.Attendance
            .Include(a => a.Employee).ThenInclude(e => e.Department)
            .AsQueryable();

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
            query = query.Where(a => a.Employee.DepartmentId == auth.EmployeeDepartmentId.Value);

        if (from.HasValue) query = query.Where(a => a.WorkDate >= from.Value);
        if (to.HasValue) query = query.Where(a => a.WorkDate <= to.Value);
        if (departmentId.HasValue) query = query.Where(a => a.Employee.DepartmentId == departmentId.Value);
        if (!string.IsNullOrWhiteSpace(status)) query = query.Where(a => a.Status.ToLower() == status.Trim().ToLower());

        var rows = await query
            .OrderByDescending(a => a.WorkDate).ThenBy(a => a.Employee.EmployeeCode)
            .Select(a => new
            {
                WorkDate = a.WorkDate.ToString("yyyy-MM-dd"),
                a.Employee.EmployeeCode,
                EmployeeName = a.Employee.FullName,
                Department = a.Employee.Department.Name,
                CheckIn = a.CheckInTime.HasValue ? a.CheckInTime.Value.ToString("u") : "",
                CheckOut = a.CheckOutTime.HasValue ? a.CheckOutTime.Value.ToString("u") : "",
                WorkMinutes = a.WorkMinutes ?? 0,
                a.Status,
                Notes = a.Notes ?? ""
            })
            .ToListAsync();

        if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
        {
            var sb = new StringBuilder();
            sb.AppendLine("WorkDate,EmployeeCode,EmployeeName,Department,CheckInUTC,CheckOutUTC,WorkMinutes,Status,Notes");
            foreach (var r in rows)
            {
                sb.AppendLine(string.Join(",",
                    _security.EscapeCsvCell(r.WorkDate),
                    _security.EscapeCsvCell(r.EmployeeCode),
                    _security.EscapeCsvCell(r.EmployeeName),
                    _security.EscapeCsvCell(r.Department),
                    _security.EscapeCsvCell(r.CheckIn),
                    _security.EscapeCsvCell(r.CheckOut),
                    _security.EscapeCsvCell(r.WorkMinutes),
                    _security.EscapeCsvCell(r.Status),
                    _security.EscapeCsvCell(r.Notes)));
            }
            return File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"attendance_report_{DateTime.UtcNow:yyyyMMdd}.csv");
        }

        return Ok(new { report = "Attendance", generatedAt = DateTime.UtcNow, count = rows.Count, rows });
    }

    [HttpGet("leaves")]
    public async Task<IActionResult> LeaveReport(
        [FromQuery] DateOnly? from,
        [FromQuery] DateOnly? to,
        [FromQuery] int? departmentId,
        [FromQuery] string? status,
        [FromQuery] string? format = "json")
    {
        var auth = HttpContext.GetAuthContext()!;
        var query = _db.LeaveRequests
            .Include(r => r.Employee).ThenInclude(e => e.Department)
            .Include(r => r.LeaveType)
            .Include(r => r.ApprovedByUser)
            .AsQueryable();

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
            query = query.Where(r => r.Employee.DepartmentId == auth.EmployeeDepartmentId.Value);

        if (from.HasValue) query = query.Where(r => r.EndDate >= from.Value);
        if (to.HasValue) query = query.Where(r => r.StartDate <= to.Value);
        if (departmentId.HasValue) query = query.Where(r => r.Employee.DepartmentId == departmentId.Value);
        if (!string.IsNullOrWhiteSpace(status)) query = query.Where(r => r.Status.ToLower() == status.Trim().ToLower());

        var rows = await query
            .OrderByDescending(r => r.CreatedAt)
            .Select(r => new
            {
                r.Id,
                r.Employee.EmployeeCode,
                EmployeeName = r.Employee.FullName,
                Department = r.Employee.Department.Name,
                LeaveType = r.LeaveType.Name,
                StartDate = r.StartDate.ToString("yyyy-MM-dd"),
                EndDate = r.EndDate.ToString("yyyy-MM-dd"),
                r.TotalDays,
                Reason = r.Reason,
                r.Status,
                ReviewedBy = r.ApprovedByUser != null ? r.ApprovedByUser.Username : ""
            })
            .ToListAsync();

        if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
        {
            var sb = new StringBuilder();
            sb.AppendLine("Id,EmployeeCode,EmployeeName,Department,LeaveType,StartDate,EndDate,TotalDays,Reason,Status,ReviewedBy");
            foreach (var r in rows)
            {
                sb.AppendLine(string.Join(",",
                    _security.EscapeCsvCell(r.Id),
                    _security.EscapeCsvCell(r.EmployeeCode),
                    _security.EscapeCsvCell(r.EmployeeName),
                    _security.EscapeCsvCell(r.Department),
                    _security.EscapeCsvCell(r.LeaveType),
                    _security.EscapeCsvCell(r.StartDate),
                    _security.EscapeCsvCell(r.EndDate),
                    _security.EscapeCsvCell(r.TotalDays),
                    _security.EscapeCsvCell(r.Reason),
                    _security.EscapeCsvCell(r.Status),
                    _security.EscapeCsvCell(r.ReviewedBy)));
            }
            return File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", $"leaves_report_{DateTime.UtcNow:yyyyMMdd}.csv");
        }

        return Ok(new { report = "Leaves", generatedAt = DateTime.UtcNow, count = rows.Count, rows });
    }
}
