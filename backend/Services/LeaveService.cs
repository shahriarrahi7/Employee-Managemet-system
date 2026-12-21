using HelloBuddy.Data;
using HelloBuddy.Models;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Services;

public class LeaveService
{
    private readonly HelloBuddyDbContext _db;

    public LeaveService(HelloBuddyDbContext db)
    {
        _db = db;
    }

    /// <summary>Calculates working days (excluding Saturday/Sunday) between StartDate and EndDate inclusive. Falls back to calendar days if all weekend.</summary>
    public decimal CalculateLeaveDays(DateOnly startDate, DateOnly endDate)
    {
        if (endDate < startDate) return 0;
        int workingDays = 0;
        int totalDays = 0;
        for (var d = startDate; d <= endDate; d = d.AddDays(1))
        {
            totalDays++;
            if (d.DayOfWeek != DayOfWeek.Saturday && d.DayOfWeek != DayOfWeek.Sunday)
                workingDays++;
        }
        return workingDays > 0 ? workingDays : totalDays;
    }

    /// <summary>Ensures an employee has LeaveBalance rows for every active LeaveType in the specified year.</summary>
    public async Task EnsureBalancesForEmployeeAsync(int employeeId, int year)
    {
        var activeTypes = await _db.LeaveTypes.Where(t => t.IsActive).ToListAsync();
        var existingTypeIds = await _db.LeaveBalances
            .Where(b => b.EmployeeId == employeeId && b.Year == year)
            .Select(b => b.LeaveTypeId)
            .ToListAsync();

        bool added = false;
        foreach (var lt in activeTypes)
        {
            if (!existingTypeIds.Contains(lt.Id))
            {
                _db.LeaveBalances.Add(new LeaveBalance
                {
                    EmployeeId = employeeId,
                    LeaveTypeId = lt.Id,
                    Year = year,
                    AllocatedDays = lt.DefaultDaysPerYear,
                    UsedDays = 0
                });
                added = true;
            }
        }
        if (added)
            await _db.SaveChangesAsync();
    }

    public async Task<bool> HasOverlappingApprovedLeaveAsync(int employeeId, DateOnly startDate, DateOnly endDate, int? excludeRequestId = null)
    {
        return await _db.LeaveRequests.AnyAsync(r =>
            r.EmployeeId == employeeId &&
            r.Status == "Approved" &&
            (excludeRequestId == null || r.Id != excludeRequestId.Value) &&
            r.StartDate <= endDate &&
            r.EndDate >= startDate);
    }
}
