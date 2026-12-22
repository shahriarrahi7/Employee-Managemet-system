using HelloBuddy.Authorization;
using HelloBuddy.Data;
using HelloBuddy.DTOs;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Controllers;

[ApiController]
[Route("api/attendance")]
public class AttendanceController : ControllerBase
{
    private readonly HelloBuddyDbContext _db;
    private readonly SecurityService _security;
    private readonly AuditService _audit;
    private readonly IConfiguration _config;

    public AttendanceController(HelloBuddyDbContext db, SecurityService security, AuditService audit, IConfiguration config)
    {
        _db = db;
        _security = security;
        _audit = audit;
        _config = config;
    }

    [HttpPost("check-in")]
    [RequireAuth]
    public async Task<IActionResult> CheckIn([FromBody] CheckInDto? dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (!auth.EmployeeId.HasValue)
            return BadRequest(new { message = "No employee profile is linked to this user account." });

        var empId = auth.EmployeeId.Value;
        var nowUtc = DateTime.UtcNow;
        var today = DateOnly.FromDateTime(DateTime.Now); // working day in server local timezone

        if (await _db.Attendance.AnyAsync(a => a.EmployeeId == empId && a.WorkDate == today))
            return Conflict(new { message = "You have already checked in today." });

        var startHour = _config.GetValue("Security:WorkStartHour", 9);
        var startMin = _config.GetValue("Security:WorkStartMinute", 0);
        var localNow = DateTime.Now;
        var lateThreshold = new DateTime(localNow.Year, localNow.Month, localNow.Day, startHour, startMin, 0);
        var status = localNow > lateThreshold ? "Late" : "Present";

        var record = new Attendance
        {
            EmployeeId = empId,
            WorkDate = today,
            CheckInTime = nowUtc,
            Status = status,
            Notes = _security.CleanOptional(dto?.Notes, 300),
            CreatedAt = nowUtc
        };
        _db.Attendance.Add(record);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ATTENDANCE_CHECK_IN", "Attendance", record.Id.ToString(),
            $"Checked in for {today:yyyy-MM-dd} with status '{status}'.", _security.GetClientIp(HttpContext));

        return StatusCode(StatusCodes.Status201Created, new
        {
            message = status == "Late" ? "Checked in (marked Late)." : "Checked in successfully!",
            id = record.Id,
            workDate = record.WorkDate,
            checkInTime = record.CheckInTime,
            status = record.Status
        });
    }

    [HttpPost("check-out")]
    [RequireAuth]
    public async Task<IActionResult> CheckOut([FromBody] CheckOutDto? dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (!auth.EmployeeId.HasValue)
            return BadRequest(new { message = "No employee profile is linked to this user account." });

        var empId = auth.EmployeeId.Value;
        var today = DateOnly.FromDateTime(DateTime.Now);
        var record = await _db.Attendance.FirstOrDefaultAsync(a => a.EmployeeId == empId && a.WorkDate == today)
            ?? await _db.Attendance
                .Where(a => a.EmployeeId == empId && a.CheckInTime != null && a.CheckOutTime == null)
                .OrderByDescending(a => a.WorkDate)
                .FirstOrDefaultAsync();

        if (record is null || record.CheckInTime is null)
            return BadRequest(new { message = "You must check in before checking out." });

        if (record.CheckOutTime.HasValue)
            return Conflict(new { message = "You have already checked out today." });

        var nowUtc = DateTime.UtcNow;
        if (nowUtc < record.CheckInTime.Value)
            return BadRequest(new { message = "Check-out time cannot be earlier than check-in time." });

        var startHour = _config.GetValue("Security:WorkStartHour", 9);
        var startMin = _config.GetValue("Security:WorkStartMinute", 0);
        var endHour = _config.GetValue("Security:WorkEndHour", 18);
        var endMin = _config.GetValue("Security:WorkEndMinute", 0);
        var shiftMinutes = Math.Max(60, ((endHour * 60 + endMin) - (startHour * 60 + startMin)));
        var halfDayMinutes = shiftMinutes / 2;

        record.CheckOutTime = nowUtc;
        record.WorkMinutes = (int)Math.Max(0, Math.Round((nowUtc - record.CheckInTime.Value).TotalMinutes));
        if (record.WorkMinutes < halfDayMinutes && record.Status == "Present")
            record.Status = "HalfDay";

        if (!string.IsNullOrWhiteSpace(dto?.Notes))
            record.Notes = _security.CleanOptional(string.IsNullOrWhiteSpace(record.Notes) ? dto.Notes : $"{record.Notes} | {dto.Notes}", 300);

        record.UpdatedAt = nowUtc;
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ATTENDANCE_CHECK_OUT", "Attendance", record.Id.ToString(),
            $"Checked out for {today:yyyy-MM-dd} ({record.WorkMinutes} min worked, status '{record.Status}').", _security.GetClientIp(HttpContext));

        return Ok(new
        {
            message = "Checked out successfully!",
            id = record.Id,
            workDate = record.WorkDate,
            checkInTime = record.CheckInTime,
            checkOutTime = record.CheckOutTime,
            workMinutes = record.WorkMinutes,
            status = record.Status
        });
    }

    [HttpGet("my")]
    [RequireAuth]
    public async Task<IActionResult> GetMyAttendance([FromQuery] DateOnly? from, [FromQuery] DateOnly? to)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (!auth.EmployeeId.HasValue) return Ok(new List<object>());

        var query = _db.Attendance.Where(a => a.EmployeeId == auth.EmployeeId.Value);
        if (from.HasValue) query = query.Where(a => a.WorkDate >= from.Value);
        if (to.HasValue) query = query.Where(a => a.WorkDate <= to.Value);

        var items = await query
            .OrderByDescending(a => a.WorkDate).ThenByDescending(a => a.Id)
            .Select(a => new
            {
                id = a.Id,
                workDate = a.WorkDate,
                checkInTime = a.CheckInTime,
                checkOutTime = a.CheckOutTime,
                workMinutes = a.WorkMinutes,
                status = a.Status,
                notes = a.Notes
            })
            .ToListAsync();

        return Ok(items);
    }

    [HttpGet]
    [RequirePermission(AppPermissions.ViewAttendance)]
    public async Task<IActionResult> GetAll(
        [FromQuery] DateOnly? from,
        [FromQuery] DateOnly? to,
        [FromQuery] int? departmentId,
        [FromQuery] string? status)
    {
        var auth = HttpContext.GetAuthContext()!;
        var query = _db.Attendance
            .Include(a => a.Employee)
                .ThenInclude(e => e.Department)
            .AsQueryable();

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
            query = query.Where(a => a.Employee.DepartmentId == auth.EmployeeDepartmentId.Value);

        if (from.HasValue) query = query.Where(a => a.WorkDate >= from.Value);
        if (to.HasValue) query = query.Where(a => a.WorkDate <= to.Value);
        if (departmentId.HasValue) query = query.Where(a => a.Employee.DepartmentId == departmentId.Value);
        if (!string.IsNullOrWhiteSpace(status))
            query = query.Where(a => a.Status.ToLower() == status.Trim().ToLower());

        var items = await query
            .OrderByDescending(a => a.WorkDate).ThenByDescending(a => a.Id)
            .Select(a => new
            {
                id = a.Id,
                employeeId = a.EmployeeId,
                employeeCode = a.Employee.EmployeeCode,
                employeeName = a.Employee.FullName,
                departmentId = a.Employee.DepartmentId,
                departmentName = a.Employee.Department.Name,
                workDate = a.WorkDate,
                checkInTime = a.CheckInTime,
                checkOutTime = a.CheckOutTime,
                workMinutes = a.WorkMinutes,
                status = a.Status,
                notes = a.Notes
            })
            .ToListAsync();

        return Ok(items);
    }

    [HttpGet("{id:int}")]
    [RequireAuth]
    public async Task<IActionResult> GetById(int id)
    {
        var auth = HttpContext.GetAuthContext()!;
        var record = await _db.Attendance
            .Include(a => a.Employee)
                .ThenInclude(e => e.Department)
            .FirstOrDefaultAsync(a => a.Id == id);
        if (record is null) return NotFound(new { message = "Attendance record not found." });

        bool isOwner = auth.EmployeeId == record.EmployeeId;
        if (!isOwner && !auth.HasPermission(AppPermissions.ViewAttendance))
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "Forbidden." });

        if (!isOwner && auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager &&
            auth.EmployeeDepartmentId != record.Employee.DepartmentId)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "Forbidden." });

        return Ok(new
        {
            id = record.Id,
            employeeId = record.EmployeeId,
            employeeCode = record.Employee.EmployeeCode,
            employeeName = record.Employee.FullName,
            departmentName = record.Employee.Department.Name,
            workDate = record.WorkDate,
            checkInTime = record.CheckInTime,
            checkOutTime = record.CheckOutTime,
            workMinutes = record.WorkMinutes,
            status = record.Status,
            notes = record.Notes
        });
    }

    [HttpPost("corrections")]
    [RequireAuth]
    public async Task<IActionResult> RequestCorrection([FromBody] AttendanceCorrectionRequestDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        if (!auth.EmployeeId.HasValue)
            return BadRequest(new { message = "No employee profile linked to this account." });

        var record = await _db.Attendance.FirstOrDefaultAsync(a => a.Id == dto.AttendanceId);
        if (record is null) return NotFound(new { message = "Attendance record not found." });
        if (record.EmployeeId != auth.EmployeeId.Value)
            return StatusCode(StatusCodes.Status403Forbidden, new { message = "You can only request corrections for your own attendance." });

        if (dto.RequestedCheckIn.HasValue && dto.RequestedCheckOut.HasValue && dto.RequestedCheckOut < dto.RequestedCheckIn)
            return BadRequest(new { message = "Requested check-out cannot be earlier than check-in." });

        var correction = new AttendanceCorrection
        {
            AttendanceId = record.Id,
            EmployeeId = auth.EmployeeId.Value,
            RequestedCheckIn = dto.RequestedCheckIn,
            RequestedCheckOut = dto.RequestedCheckOut,
            RequestedStatus = _security.CleanOptional(dto.RequestedStatus, 20),
            Reason = dto.Reason.Trim(),
            Status = "Pending",
            CreatedAt = DateTime.UtcNow
        };
        _db.AttendanceCorrections.Add(correction);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, "ATTENDANCE_CORRECTION_REQUESTED", "AttendanceCorrection",
            correction.Id.ToString(), $"Correction requested for attendance #{record.Id}.", _security.GetClientIp(HttpContext));

        return StatusCode(StatusCodes.Status201Created, new
        {
            message = "Attendance correction request submitted for manager approval.",
            id = correction.Id,
            status = correction.Status
        });
    }

    [HttpGet("corrections")]
    [RequirePermission(AppPermissions.ManageAttendance, AppPermissions.ViewAttendance)]
    public async Task<IActionResult> GetCorrections([FromQuery] string? status)
    {
        var auth = HttpContext.GetAuthContext()!;
        var query = _db.AttendanceCorrections
            .Include(c => c.Employee)
            .Include(c => c.Attendance)
            .Include(c => c.ReviewedByUser)
            .AsQueryable();

        if (auth.IsDepartmentManager && !auth.IsSuperAdmin && !auth.IsHrManager && auth.EmployeeDepartmentId.HasValue)
            query = query.Where(c => c.Employee.DepartmentId == auth.EmployeeDepartmentId.Value);

        if (!string.IsNullOrWhiteSpace(status))
            query = query.Where(c => c.Status.ToLower() == status.Trim().ToLower());

        var items = await query
            .OrderByDescending(c => c.CreatedAt)
            .Select(c => new
            {
                id = c.Id,
                attendanceId = c.AttendanceId,
                workDate = c.Attendance.WorkDate,
                employeeId = c.EmployeeId,
                employeeName = c.Employee.FullName,
                employeeCode = c.Employee.EmployeeCode,
                requestedCheckIn = c.RequestedCheckIn,
                requestedCheckOut = c.RequestedCheckOut,
                requestedStatus = c.RequestedStatus,
                reason = c.Reason,
                status = c.Status,
                reviewedBy = c.ReviewedByUser != null ? c.ReviewedByUser.Username : null,
                reviewComment = c.ReviewComment,
                createdAt = c.CreatedAt
            })
            .ToListAsync();

        return Ok(items);
    }

    [HttpPatch("corrections/{id:int}/review")]
    [RequirePermission(AppPermissions.ManageAttendance)]
    public async Task<IActionResult> ReviewCorrection(int id, [FromBody] ReviewCorrectionDto dto)
    {
        var auth = HttpContext.GetAuthContext()!;
        var decision = dto.Decision.Trim();
        if (!decision.Equals("Approved", StringComparison.OrdinalIgnoreCase) &&
            !decision.Equals("Rejected", StringComparison.OrdinalIgnoreCase))
            return BadRequest(new { message = "Decision must be 'Approved' or 'Rejected'." });

        await using var tx = await _db.Database.BeginTransactionAsync();
        var corr = await _db.AttendanceCorrections
            .Include(c => c.Attendance)
            .Include(c => c.Employee)
            .FirstOrDefaultAsync(c => c.Id == id);

        if (corr is null) return NotFound(new { message = "Correction request not found." });
        if (corr.Status != "Pending") return Conflict(new { message = $"Correction already {corr.Status.ToLower()}." });
        if (corr.Employee.UserId == auth.UserId)
            return BadRequest(new { message = "You cannot review your own attendance correction." });

        var normalized = decision.Equals("Approved", StringComparison.OrdinalIgnoreCase) ? "Approved" : "Rejected";
        corr.Status = normalized;
        corr.ReviewedByUserId = auth.UserId;
        corr.ReviewComment = _security.CleanOptional(dto.Comment, 300);
        corr.ReviewedAt = DateTime.UtcNow;
        corr.UpdatedAt = DateTime.UtcNow;

        if (normalized == "Approved")
        {
            if (corr.RequestedCheckIn.HasValue) corr.Attendance.CheckInTime = corr.RequestedCheckIn;
            if (corr.RequestedCheckOut.HasValue) corr.Attendance.CheckOutTime = corr.RequestedCheckOut;
            if (corr.Attendance.CheckInTime.HasValue && corr.Attendance.CheckOutTime.HasValue)
                corr.Attendance.WorkMinutes = (int)Math.Max(0, (corr.Attendance.CheckOutTime.Value - corr.Attendance.CheckInTime.Value).TotalMinutes);
            if (!string.IsNullOrWhiteSpace(corr.RequestedStatus))
                corr.Attendance.Status = corr.RequestedStatus;
            corr.Attendance.UpdatedAt = DateTime.UtcNow;
        }

        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        await _audit.LogAsync(auth.UserId, auth.Username, $"ATTENDANCE_CORRECTION_{normalized.ToUpperInvariant()}",
            "AttendanceCorrection", id.ToString(), $"Correction #{id} for {corr.Employee.EmployeeCode} {normalized}.", _security.GetClientIp(HttpContext));

        return Ok(new { message = $"Attendance correction {normalized.ToLower()}." });
    }
}
