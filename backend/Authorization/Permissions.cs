using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace HelloBuddy.Authorization;

public static class SystemRoles
{
    public const string SuperAdmin = "Super Admin";
    public const string HrManager = "HR Manager";
    public const string DepartmentManager = "Department Manager";
    public const string Employee = "Employee";

    public static readonly string[] All = { SuperAdmin, HrManager, DepartmentManager, Employee };
}

public static class AppPermissions
{
    public const string ViewEmployees = "ViewEmployees";
    public const string CreateEmployee = "CreateEmployee";
    public const string UpdateEmployee = "UpdateEmployee";
    public const string ManageDepartments = "ManageDepartments";
    public const string ViewAttendance = "ViewAttendance";
    public const string ManageAttendance = "ManageAttendance";
    public const string ApplyLeave = "ApplyLeave";
    public const string ApproveLeave = "ApproveLeave";
    public const string ManageUsers = "ManageUsers";
    public const string ViewReports = "ViewReports";
    public const string ManageRoles = "ManageRoles";
    public const string ViewAuditLogs = "ViewAuditLogs";

    public static readonly (string Name, string Category, string Description)[] Definitions =
    {
        (ViewEmployees, "Employees", "View employee directory and details"),
        (CreateEmployee, "Employees", "Add new employee records"),
        (UpdateEmployee, "Employees", "Update employee details and activation status"),
        (ManageDepartments, "Departments", "Create, edit, and deactivate departments and designations"),
        (ViewAttendance, "Attendance", "View employee attendance records"),
        (ManageAttendance, "Attendance", "Manage attendance records and approve corrections"),
        (ApplyLeave, "Leaves", "Submit and cancel own leave requests"),
        (ApproveLeave, "Leaves", "Approve or reject employee leave requests"),
        (ManageUsers, "Administration", "Create, edit, lock/unlock, reset passwords for user accounts"),
        (ViewReports, "Reports", "View and export business reports"),
        (ManageRoles, "Administration", "Manage roles, permissions, and user role assignments"),
        (ViewAuditLogs, "Security", "View security and system audit trail")
    };
}

public sealed record AuthContext(
    int SessionId,
    DateTime SessionCreatedAt,
    DateTime SessionExpiresAt,
    int UserId,
    string Username,
    string? FullName,
    string? Email,
    bool IsActive,
    bool TwoFactorEnabled,
    bool LoginAlertsEnabled,
    DateTime? LastLoginAt,
    DateTime CreatedAt,
    int? EmployeeId,
    int? EmployeeDepartmentId,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Permissions
)
{
    public bool IsSuperAdmin => Roles.Any(r => string.Equals(r, SystemRoles.SuperAdmin, StringComparison.OrdinalIgnoreCase));
    public bool IsHrManager => Roles.Any(r => string.Equals(r, SystemRoles.HrManager, StringComparison.OrdinalIgnoreCase));
    public bool IsDepartmentManager => Roles.Any(r => string.Equals(r, SystemRoles.DepartmentManager, StringComparison.OrdinalIgnoreCase));
    public bool HasPermission(string permission) => IsSuperAdmin || Permissions.Contains(permission, StringComparer.OrdinalIgnoreCase);

    public string PrimaryRole
    {
        get
        {
            if (IsSuperAdmin) return SystemRoles.SuperAdmin;
            if (IsHrManager) return SystemRoles.HrManager;
            if (IsDepartmentManager) return SystemRoles.DepartmentManager;
            return Roles.FirstOrDefault() ?? SystemRoles.Employee;
        }
    }

    public string DashboardTarget
    {
        get
        {
            if (IsSuperAdmin) return "admin.html";
            if (IsHrManager || IsDepartmentManager) return "hr.html";
            return "user.html";
        }
    }
}

public static class HttpContextAuthExtensions
{
    public const string AuthContextItemKey = "HB_AUTH_CONTEXT";

    public static AuthContext? GetAuthContext(this HttpContext context)
        => context.Items.TryGetValue(AuthContextItemKey, out var value) ? value as AuthContext : null;
}

/// <summary>Requires an authenticated session (returns 401 if missing/invalid/expired/revoked).</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public class RequireAuthAttribute : Attribute, IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var auth = context.HttpContext.GetAuthContext();
        if (auth is null)
        {
            context.Result = new ObjectResult(new { message = "Authentication required. Please sign in again." })
            {
                StatusCode = StatusCodes.Status401Unauthorized
            };
            return;
        }
        await next();
    }
}

/// <summary>Requires an authenticated session AND at least one specified permission (returns 403 otherwise).</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public class RequirePermissionAttribute : Attribute, IAsyncActionFilter
{
    private readonly string[] _permissions;

    public RequirePermissionAttribute(params string[] permissions)
    {
        _permissions = permissions;
    }

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var auth = context.HttpContext.GetAuthContext();
        if (auth is null)
        {
            context.Result = new ObjectResult(new { message = "Authentication required. Please sign in again." })
            {
                StatusCode = StatusCodes.Status401Unauthorized
            };
            return;
        }

        if (_permissions.Length > 0 && !_permissions.Any(auth.HasPermission))
        {
            context.Result = new ObjectResult(new
            {
                message = $"Forbidden. Missing required permission: {string.Join(" or ", _permissions)}."
            })
            {
                StatusCode = StatusCodes.Status403Forbidden
            };
            return;
        }

        await next();
    }
}
