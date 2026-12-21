using HelloBuddy.Data;
using HelloBuddy.Models;

namespace HelloBuddy.Services;

public class AuditService
{
    private readonly HelloBuddyDbContext _db;
    private readonly ILogger<AuditService> _logger;

    public AuditService(HelloBuddyDbContext db, ILogger<AuditService> logger)
    {
        _db = db;
        _logger = logger;
    }

    public async Task LogAsync(
        int? userId,
        string? username,
        string action,
        string? entityType = null,
        string? entityId = null,
        string? details = null,
        string? ipAddress = null)
    {
        try
        {
            _db.AuditLogs.Add(new AuditLog
            {
                UserId = userId,
                Username = Trim(username, 100),
                Action = Trim(action, 80) ?? "EVENT",
                EntityType = Trim(entityType, 60),
                EntityId = Trim(entityId, 60),
                Details = Trim(details, 600),
                IpAddress = Trim(ipAddress, 64),
                CreatedAt = DateTime.UtcNow
            });
            await _db.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Audit log write failed for {Action}: {Message}", action, ex.Message);
        }
    }

    private static string? Trim(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var s = value.Trim();
        return s.Length > maxLen ? s[..maxLen] : s;
    }
}
