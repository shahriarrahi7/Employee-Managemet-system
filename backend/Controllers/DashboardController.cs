using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/dashboard")]
public class DashboardController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly LeaveService _leaveService;

    public DashboardController(HelloBuddyDbContext db, LeaveService leaveService)
    {
        _db = db;
        _leaveService = leaveService;
    }

    [HttpGet("admin")]
    [RequirePermission(AppPermissions.ManageUsers, AppPermissions.ViewAuditLogs, AppPermissions.ManageRoles)]
    public async Task<IActionResult> GetAdminDashboard()
    {
        var today = DateOnly.FromDateTime(DateTime.Now);
        var now = DateTime.UtcNow;

        var totalEmployees = await _db.Employees.CountAsync();
        var activeEmployees = await _db.Employees.CountAsync(e => e.IsActive);
        var inactiveEmployees = totalEmployees - activeEmployees;
        var totalDepartments = await _db.Departments.CountAsync(d => d.IsActive);
        var totalUsers = await _db.Users.CountAsync();
        var activeSessions = await _db.UserSessions.CountAsync(s => !s.IsRevoked && s.ExpiresAt > now);
        var lockedUsers = await _db.Users.CountAsync(u => u.LockoutUntil != null && u.LockoutUntil > now);
        var pendingLeaves = await _db.LeaveRequests.CountAsync(r => r.Status == "Pending");
        var pendingCorrections = await _db.AttendanceCorrections.CountAsync(c => c.Status == "Pending");
        var todayPresent = await _db.Attendance.CountAsync(a => a.WorkDate == today && (a.Status == "Present" || a.Status == "Late" || a.Status == "HalfDay"));
        var todayLate = await _db.Attendance.CountAsync(a => a.WorkDate == today && a.Status == "Late");

        var byDepartment = await _db.Departments
            .Where(d => d.IsActive)
            .Select(d => new { name = d.Name, code = d.Code, count = d.Employees.Count(e => e.IsActive) })
            .OrderByDescending(x => x.count)
            .ToListAsync();

        var recentLogs = await _db.AuditLogs
            .OrderByDescending(l => l.CreatedAt)
            .Take(12)
            .Select(l => new { l.Id, l.Username, l.Action, l.EntityType, l.Details, l.CreatedAt })
            .ToListAsync();

        return Ok(new
        {
            database = _db.Database.GetDbConnection().Database,
            server = _db.Database.GetDbConnection().DataSource,
            totalEmployees,
            activeEmployees,
            inactiveEmployees,
            totalDepartments,
            totalUsers,
            activeSessions,
            lockedUsers,
            pendingLeaves,
            pendingCorrections,
            todayAttendance = new { date = today, present = todayPresent, late = todayLate, absent = Math.Max(0, activeEmployees - todayPresent) },
            departmentBreakdown = byDepartment,
            recentAuditLogs = recentLogs
        });
    }

    [HttpGet("hr")]
    [RequirePermission(AppPermissions.ViewEmployees, AppPermissions.ApproveLeave, AppPermissions.ViewAttendance)]
    public async Task<IActionResult> GetHrDashboard()
    {
        var auth = HttpContext.GetAuthContext()!;
        var today = DateOnly.FromDateTime(DateTime.Now);
        bool deptScoped = auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue;
        int? deptId = deptScoped ? auth.EmployeeDepartmentId : null;

        var empQuery = _db.Employees.AsQueryable();
        var attQuery = _db.Attendance.Where(a => a.WorkDate == today).Include(a => a.Employee).AsQueryable();
        var leaveQuery = _db.LeaveRequests.Where(r => r.Status == "Pending").Include(r => r.Employee).AsQueryable();
        var corrQuery = _db.AttendanceCorrections.Where(c => c.Status == "Pending").Include(c => c.Employee).AsQueryable();

        if (deptId.HasValue)
        {
            empQuery = empQuery.Where(e => e.DepartmentId == deptId.Value);
            attQuery = attQuery.Where(a => a.Employee.DepartmentId == deptId.Value);
            leaveQuery = leaveQuery.Where(r => r.Employee.DepartmentId == deptId.Value);
            corrQuery = corrQuery.Where(c => c.Employee.DepartmentId == deptId.Value);
        }

        var totalEmployees = await empQuery.CountAsync();
        var activeEmployees = await empQuery.CountAsync(e => e.IsActive);
        var presentToday = await attQuery.CountAsync(a => a.Status == "Present" || a.Status == "Late" || a.Status == "HalfDay");
        var lateToday = await attQuery.CountAsync(a => a.Status == "Late");
        var pendingLeaves = await leaveQuery.CountAsync();
        var pendingCorrections = await corrQuery.CountAsync();
        var totalDepartments = await _db.Departments.CountAsync(d => d.IsActive);

        var departments = await _db.Departments
            .Where(d => d.IsActive)
            .Select(d => new { id = d.Id, name = d.Name, code = d.Code, employeeCount = d.Employees.Count(e => e.IsActive) })
            .OrderByDescending(d => d.employeeCount)
            .ToListAsync();

        return Ok(new
        {
            scope = deptScoped ? "Department" : "Organization",
            totalEmployees,
            activeEmployees,
            inactiveEmployees = totalEmployees - activeEmployees,
            totalDepartments,
            presentToday,
            lateToday,
            pendingLeaves,
            pendingCorrections,
            departments
        });
    }

    [HttpGet("employee")]
    [RequireAuth]
    public async Task<IActionResult> GetEmployeeDashboard()
    {
        var auth = HttpContext.GetAuthContext()!;
        var today = DateOnly.FromDateTime(DateTime.Now);
        int year = DateTime.UtcNow.Year;

        object? employee = null;
        object? todayAttendance = null;
        object balances = Array.Empty<object>();
        int pendingLeaves = 0;
        int approvedLeaves = 0;
        int monthPresentDays = 0;

        if (auth.EmployeeId.HasValue)
        {
            var emp = await _db.Employees
                .Include(e => e.Department)
                .Include(e => e.Designation)
                .FirstOrDefaultAsync(e => e.Id == auth.EmployeeId.Value);

            if (emp is not null)
            {
                employee = new
                {
                    emp.Id,
                    emp.EmployeeCode,
                    emp.FullName,
                    emp.Email,
                    emp.Phone,
                    emp.Address,
                    emp.JoiningDate,
                    emp.EmploymentStatus,
                    departmentName = emp.Department.Name,
                    designationTitle = emp.Designation?.Title
                };

                var att = await _db.Attendance.FirstOrDefaultAsync(a => a.EmployeeId == emp.Id && a.WorkDate == today);
                if (att is not null)
                {
                    todayAttendance = new
                    {
                        att.Id,
                        att.WorkDate,
                        att.CheckInTime,
                        att.CheckOutTime,
                        att.WorkMinutes,
                        att.Status
                    };
                }

                var monthStart = new DateOnly(today.Year, today.Month, 1);
                monthPresentDays = await _db.Attendance.CountAsync(a =>
                    a.EmployeeId == emp.Id && a.WorkDate >= monthStart && a.WorkDate <= today);

                await _leaveService.EnsureBalancesForEmployeeAsync(emp.Id, year);
                balances = await _db.LeaveBalances
                    .Include(b => b.LeaveType)
                    .Where(b => b.EmployeeId == emp.Id && b.Year == year)
                    .Select(b => new
                    {
                        leaveType = b.LeaveType.Name,
                        allocated = b.AllocatedDays,
                        used = b.UsedDays,
                        remaining = b.AllocatedDays - b.UsedDays
                    })
                    .ToListAsync();

                pendingLeaves = await _db.LeaveRequests.CountAsync(r => r.EmployeeId == emp.Id && r.Status == "Pending");
                approvedLeaves = await _db.LeaveRequests.CountAsync(r => r.EmployeeId == emp.Id && r.Status == "Approved" && r.StartDate.Year == year);
            }
        }

        var activeSessions = await _db.UserSessions.CountAsync(s =>
            s.UserId == auth.UserId && !s.IsRevoked && s.ExpiresAt > DateTime.UtcNow);

        return Ok(new
        {
            employee,
            todayAttendance,
            monthPresentDays,
            pendingLeaves,
            approvedLeaves,
            activeSessions,
            leaveBalances = balances
        });
    }
}
