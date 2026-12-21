using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/leaves")]
public class LeavesController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly LeaveService _leaveService;
    private readonly SecurityService _security;
    private readonly AuditService _audit;

    public LeavesController(HelloBuddyDbContext db, LeaveService leaveService, SecurityService security, AuditService audit)
    {
        _db = db;
        _leaveService = leaveService;
        _security = security;
        _audit = audit;
    }

    [HttpGet("types")]
    [RequireAuth]
    public async Task<IActionResult> GetLeaveTypes()
    {
        var types = await _db.LeaveTypes
            .Where(t => t.IsActive)
            .OrderBy(t => t.Name)
            .Select(t => new { id = t.Id, name = t.Name, code = t.Code, defaultDaysPerYear = t.DefaultDaysPerYear, isPaid = t.IsPaid, description = t.Description })
            .ToListAsync();
        return Ok(types);
    }

    [HttpGet("balance")]
    [RequireAuth]
    public async Task<IActionResult> GetMyBalances([FromQuery] int? year, [FromQuery] int? employeeId)
    {
        var auth = HttpContext.GetAuthContext()!;
        int targetYear = year ?? DateTime.UtcNow.Year;
        int? targetEmpId = auth.EmployeeId;

        if (employeeId.HasValue && employeeId.Value != auth.EmployeeId)
        {
            if (!auth.HasPermission(AppPermissions.ApproveLeave) && !auth.HasPermission(AppPermissions.ViewEmployees))
                return StatusCode(StatusCodes.Status403Forbidden, new { message = "You can only view your own leave balance." });
            targetEmpId = employeeId.Value;
        }

        if (!targetEmpId.HasValue) return Ok(new List<object>());

        await _leaveService.EnsureBalancesForEmployeeAsync(targetEmpId.Value, targetYear);

        var balances = await _db.LeaveBalances
            .Include(b => b.LeaveType)
            .Where(b => b.EmployeeId == targetEmpId.Value && b.Year == targetYear)
            .OrderBy(b => b.LeaveType.Name)
            .Select(b => new
            {
                id = b.Id,
                leaveTypeId = b.LeaveTypeId,
                leaveTypeName = b.LeaveType.Name,
                code = b.LeaveType.Code,
                year = b.Year,
                allocatedDays = b.AllocatedDays,
                usedDays = b.UsedDays,
                remainingDays = b.AllocatedDays - b.UsedDays
            })
            .ToListAsync();

        return Ok(balances);
    }

    [HttpPost]
    [RequireAuth]
    public async Task<IActionResult> Apply([FromBody] CreateLeaveRequestDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (!auth.EmployeeId.HasValue)
            return BadRequest(new { message = "No employee profile linked to this account." });

        if (dto.EndDate < dto.StartDate)
            return BadRequest(new { message = "End date cannot be earlier than start date." });

        var leaveType = await _db.LeaveTypes.FirstOrDefaultAsync(t => t.Id == dto.LeaveTypeId && t.IsActive);
        if (leaveType is null)
            return BadRequest(new { message = "Invalid leave type selected." });

        var empId = auth.EmployeeId.Value;
        var totalDays = _leaveService.CalculateLeaveDays(dto.StartDate, dto.EndDate);
        if (totalDays <= 0)
            return BadRequest(new { message = "Leave duration must be at least 1 day." });

        if (await _leaveService.HasOverlappingApprovedLeaveAsync(empId, dto.StartDate, dto.EndDate))
            return Conflict(new { message = "You already have an approved leave overlapping these dates." });

        int year = dto.StartDate.Year;
        await _leaveService.EnsureBalancesForEmployeeAsync(empId, year);
        var balance = await _db.LeaveBalances.FirstAsync(b =>
            b.EmployeeId == empId && b.LeaveTypeId == dto.LeaveTypeId && b.Year == year);

        var remaining = balance.AllocatedDays - balance.UsedDays;
        if (leaveType.IsPaid && totalDays > remaining)
            return BadRequest(new { message = $"Insufficient {leaveType.Name} balance. Requested: {totalDays} day(s), Remaining: {remaining} day(s)." });

        // NOTE: Pending requests DO NOT deduct balance until approved.
        var req = new LeaveRequest
        {
            EmployeeId = empId,
            LeaveTypeId = dto.LeaveTypeId,
            StartDate = dto.StartDate,
            EndDate = dto.EndDate,
            TotalDays = totalDays,
            Reason = dto.Reason.Trim(),
            Status = "Pending",
            CreatedAt = DateTime.UtcNow
        };
        _db.LeaveRequests.Add(req);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "LEAVE_APPLIED", "LeaveRequest", req.Id.ToString(),
            $"Applied for {totalDays} day(s) of {leaveType.Name} ({dto.StartDate:yyyy-MM-dd} to {dto.EndDate:yyyy-MM-dd}).",
            _security.GetClientIp(HttpContext));

        return StatusCode(StatusCodes.Status201Created, new
        {
            message = $"Leave request submitted ({totalDays} day(s), status: Pending).",
            id = req.Id,
            totalDays,
            status = req.Status
        });
    }

    [HttpGet("my")]
    [RequireAuth]
    public async Task<IActionResult> GetMyLeaves()
    {
        var auth = HttpContext.GetAuthContext()!;
        if (!auth.EmployeeId.HasValue) return Ok(new List<object>());

        var items = await _db.LeaveRequests
            .Include(r => r.Employee)
                .ThenInclude(e => e.Department)
            .Include(r => r.LeaveType)
            .Include(r => r.ApprovedByUser)
            .Where(r => r.EmployeeId == auth.EmployeeId.Value)
            .OrderByDescending(r => r.CreatedAt)
            .Select(r => new
            {
                id = r.Id,
                employeeId = r.EmployeeId,
                employeeCode = r.Employee.EmployeeCode,
                employeeName = r.Employee.FullName,
                departmentName = r.Employee.Department.Name,
                leaveTypeId = r.LeaveTypeId,
                leaveTypeName = r.LeaveType.Name,
                startDate = r.StartDate,
                endDate = r.EndDate,
                totalDays = r.TotalDays,
                reason = r.Reason,
                status = r.Status,
                approvedBy = r.ApprovedByUser != null ? r.ApprovedByUser.Username : null,
                decisionComment = r.DecisionComment,
                decisionAt = r.DecisionAt,
                createdAt = r.CreatedAt
            })
            .ToListAsync();

        return Ok(items);
    }

    [HttpGet]
    [RequirePermission(AppPermissions.ApproveLeave, AppPermissions.ViewReports, AppPermissions.ViewAttendance)]
    public async Task<IActionResult> GetAll([FromQuery] string? status, [FromQuery] int? departmentId)
    {
        var auth = HttpContext.GetAuthContext()!;
        var query = _db.LeaveRequests
            .Include(r => r.Employee)
                .ThenInclude(e => e.Department)
            .Include(r => r.LeaveType)
            .Include(r => r.ApprovedByUser)
            .AsQueryable();

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
            query = query.Where(r => r.Employee.DepartmentId == auth.EmployeeDepartmentId.Value);

        if (!string.IsNullOrWhiteSpace(status))
            query = query.Where(r => r.Status.ToLower() == status.Trim().ToLower());
        if (departmentId.HasValue)
            query = query.Where(r => r.Employee.DepartmentId == departmentId.Value);

        var items = await query
            .OrderByDescending(r => r.CreatedAt)
            .Select(r => new
            {
                id = r.Id,
                employeeId = r.EmployeeId,
                employeeCode = r.Employee.EmployeeCode,
                employeeName = r.Employee.FullName,
                departmentId = r.Employee.DepartmentId,
                departmentName = r.Employee.Department.Name,
                leaveTypeId = r.LeaveTypeId,
                leaveTypeName = r.LeaveType.Name,
                startDate = r.StartDate,
                endDate = r.EndDate,
                totalDays = r.TotalDays,
                reason = r.Reason,
                status = r.Status,
                approvedBy = r.ApprovedByUser != null ? r.ApprovedByUser.Username : null,
                decisionComment = r.DecisionComment,
                decisionAt = r.DecisionAt,
                createdAt = r.CreatedAt
            })
            .ToListAsync();

        return Ok(items);
    }

    [HttpGet("{id:int}")]
    [RequireAuth]
    public async Task<IActionResult> GetById(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var req = await _db.LeaveRequests
            .Include(r => r.Employee)
                .ThenInclude(e => e.Department)
            .Include(r => r.LeaveType)
            .Include(r => r.ApprovedByUser)
            .FirstOrDefaultAsync(r => r.Id == id);
        if (req is null) return NotFound(new { message = "Leave request not found." });

        bool isOwner = auth.EmployeeId == req.EmployeeId;
        if (!isOwner && !auth.HasPermission(AppPermissions.ApproveLeave))
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "Forbidden." });

        return Ok(new
        {
            id = req.Id,
            employeeId = req.EmployeeId,
            employeeName = req.Employee.FullName,
            departmentName = req.Employee.Department.Name,
            leaveTypeName = req.LeaveType.Name,
            startDate = req.StartDate,
            endDate = req.EndDate,
            totalDays = req.TotalDays,
            reason = req.Reason,
            status = req.Status,
            approvedBy = req.ApprovedByUser?.Username,
            decisionComment = req.DecisionComment,
            decisionAt = req.DecisionAt,
            createdAt = req.CreatedAt
        });
    }

    [HttpPatch("{id:int}/approve")]
    [RequirePermission(AppPermissions.ApproveLeave)]
    public async Task<IActionResult> Approve(int id, [FromBody] LeaveDecisionDto? dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        await using var tx = await _db.Database.BeginTransactionAsync();

        var req = await _db.LeaveRequests
            .Include(r => r.Employee)
            .Include(r => r.LeaveType)
            .FirstOrDefaultAsync(r => r.Id == id);

        if (req is null) return NotFound(new { message = "Leave request not found." });
        if (req.Status != "Pending")
            return Conflict(new { message = $"Leave request is already {req.Status} and cannot be approved again." });

        // Employees CANNOT approve their own leave
        if (req.Employee.UserId == auth.UserId)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You cannot approve your own leave request." });

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager &&
            auth.EmployeeDepartmentId != req.Employee.DepartmentId)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You can only approve leaves for your own department." });

        if (await _leaveService.HasOverlappingApprovedLeaveAsync(req.EmployeeId, req.StartDate, req.EndDate, excludeRequestId: req.Id))
            return Conflict(new { message = "Cannot approve: employee already has an overlapping approved leave." });

        var year = req.StartDate.Year;
        await _leaveService.EnsureBalancesForEmployeeAsync(req.EmployeeId, year);
        var balance = await _db.LeaveBalances.FirstAsync(b =>
            b.EmployeeId == req.EmployeeId && b.LeaveTypeId == req.LeaveTypeId && b.Year == year);

        var remaining = balance.AllocatedDays - balance.UsedDays;
        if (req.LeaveType.IsPaid && req.TotalDays > remaining)
            return BadRequest(new { message = $"Insufficient balance ({remaining} remaining, {req.TotalDays} requested)." });

        req.Status = "Approved";
        req.ApprovedByUserId = auth.UserId;
        req.DecisionComment = _security.CleanOptional(dto?.Comment, 300);
        req.DecisionAt = DateTime.UtcNow;
        req.UpdatedAt = DateTime.UtcNow;

        balance.UsedDays += req.TotalDays;
        balance.UpdatedAt = DateTime.UtcNow;

        // Sync approved leave days into Attendance table as 'OnLeave' so employee appears in Attendance Records & Reports
        await SyncApprovedLeaveToAttendanceAsync(req);

        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "LEAVE_APPROVED", "LeaveRequest", req.Id.ToString(),
            $"Approved {req.TotalDays}d {req.LeaveType.Name} for {req.Employee.EmployeeCode}. Remaining: {balance.AllocatedDays - balance.UsedDays}d.",
            _security.GetClientIp(HttpContext));

        return Ok(new
        {
            message = $"Leave request #{req.Id} approved and balance updated.",
            status = req.Status,
            remainingDays = balance.AllocatedDays - balance.UsedDays
        });
    }

    [HttpPatch("{id:int}/reject")]
    [RequirePermission(AppPermissions.ApproveLeave)]
    public async Task<IActionResult> Reject(int id, [FromBody] LeaveDecisionDto? dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var req = await _db.LeaveRequests
            .Include(r => r.Employee)
            .FirstOrDefaultAsync(r => r.Id == id);

        if (req is null) return NotFound(new { message = "Leave request not found." });
        if (req.Status != "Pending")
            return Conflict(new { message = $"Leave request is already {req.Status}." });

        if (req.Employee.UserId == auth.UserId)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You cannot reject your own leave request." });

        req.Status = "Rejected";
        req.ApprovedByUserId = auth.UserId;
        req.DecisionComment = _security.CleanOptional(dto?.Comment, 300);
        req.DecisionAt = DateTime.UtcNow;
        req.UpdatedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync();
        await _audit.LogAsync(auth.UserId, auth.Username, "LEAVE_REJECTED", "LeaveRequest", req.Id.ToString(),
            $"Rejected leave request #{req.Id} for {req.Employee.EmployeeCode}.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Leave request #{req.Id} rejected." });
    }

    [HttpPatch("{id:int}/cancel")]
    [RequireAuth]
    public async Task<IActionResult> Cancel(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var req = await _db.LeaveRequests.Include(r => r.Employee).FirstOrDefaultAsync(r => r.Id == id);
        if (req is null) return NotFound(new { message = "Leave request not found." });

        bool isOwner = auth.EmployeeId == req.EmployeeId;
        if (!isOwner && !auth.IsSuperAdmin)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You can only cancel your own pending leave requests." });

        if (req.Status != "Pending")
            return BadRequest(new { message = "Only pending leave requests can be cancelled." });

        req.Status = "Cancelled";
        req.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "LEAVE_CANCELLED", "LeaveRequest", req.Id.ToString(),
            $"Cancelled pending leave request #{req.Id}.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Leave request #{req.Id} cancelled." });
    }

    private async Task SyncApprovedLeaveToAttendanceAsync(LeaveRequest req)
    {
        var hasWeekdays = false;
        for (var d = req.StartDate; d <= req.EndDate; d = d.AddDays(1))
        {
            if (d.DayOfWeek != DayOfWeek.Saturday && d.DayOfWeek != DayOfWeek.Sunday)
            {
                hasWeekdays = true;
                break;
            }
        }

        var noteText = _security.CleanOptional($"{req.LeaveType.Name}: {req.Reason}", 300);
        for (var d = req.StartDate; d <= req.EndDate; d = d.AddDays(1))
        {
            if (hasWeekdays && (d.DayOfWeek == DayOfWeek.Saturday || d.DayOfWeek == DayOfWeek.Sunday))
                continue;

            var existing = await _db.Attendance.FirstOrDefaultAsync(a => a.EmployeeId == req.EmployeeId && a.WorkDate == d);
            if (existing is null)
            {
                _db.Attendance.Add(new Attendance
                {
                    EmployeeId = req.EmployeeId,
                    WorkDate = d,
                    Status = "OnLeave",
                    Notes = noteText,
                    CreatedAt = DateTime.UtcNow
                });
            }
            else if (existing.CheckInTime is null)
            {
                existing.Status = "OnLeave";
                existing.Notes = noteText;
                existing.UpdatedAt = DateTime.UtcNow;
            }
            else if (string.IsNullOrWhiteSpace(existing.Notes) || !existing.Notes.Contains(req.LeaveType.Name, StringComparison.OrdinalIgnoreCase))
            {
                existing.Notes = _security.CleanOptional(
                    string.IsNullOrWhiteSpace(existing.Notes)
                        ? $"{req.LeaveType.Name} (Approved Leave)"
                        : $"{existing.Notes} | {req.LeaveType.Name} (Approved Leave)", 300);
                existing.UpdatedAt = DateTime.UtcNow;
            }
        }
    }
}
