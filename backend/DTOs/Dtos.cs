using System.ComponentModel.DataAnnotations;

namespace HelloBuddy.DTOs;

// ==================== AUTH ====================
public record RegisterRequestDto(
    [Required, MinLength(3), MaxLength(100)] string Username,
    [Required, MinLength(6), MaxLength(128)] string Password,
    [Required] string ConfirmPassword,
    [MaxLength(120)] string? FullName = null,
    [EmailAddress, MaxLength(150)] string? Email = null,
    string? Role = null,
    string? AdminCode = null
);

public record LoginRequestDto(
    [Required] string Username,
    [Required] string Password,
    bool RememberMe = false
);

public record LogoutRequestDto(string? Reason = null);

public record ChangePasswordRequestDto(
    [Required] string CurrentPassword,
    [Required, MinLength(6), MaxLength(128)] string NewPassword,
    [Required] string ConfirmPassword
);

public record ForgotPasswordRequestDto([Required] string UsernameOrEmail);

public record ResetPasswordRequestDto(
    [Required] string Token,
    [Required, MinLength(6), MaxLength(128)] string NewPassword,
    [Required] string ConfirmPassword
);

public record UpdatePreferencesRequestDto(
    [MaxLength(120)] string? FullName,
    [MaxLength(150)] string? Email,
    bool? LoginAlertsEnabled,
    bool? TwoFactorEnabled
);

// ==================== ADMIN USERS ====================
public record AdminCreateUserDto(
    [Required, MinLength(3), MaxLength(100)] string Username,
    [Required, MinLength(6), MaxLength(128)] string Password,
    string? ConfirmPassword,
    string? Role,
    [MaxLength(120)] string? FullName,
    [MaxLength(150)] string? Email,
    bool? IsActive = true
);

public record AdminUpdateUserDto(
    [MaxLength(120)] string? FullName,
    [MaxLength(150)] string? Email,
    string? Role,
    bool? IsActive
);

public record AdminResetPasswordDto([Required, MinLength(6), MaxLength(128)] string NewPassword);

// ==================== EMPLOYEES ====================
public record CreateEmployeeDto(
    [Required, MinLength(2), MaxLength(120)] string FullName,
    [Required, EmailAddress, MaxLength(150)] string Email,
    [MaxLength(30)] string? Phone,
    [MaxLength(300)] string? Address,
    [Range(1, int.MaxValue)] int DepartmentId,
    int? DesignationId,
    DateOnly? JoiningDate,
    string? EmploymentStatus = "Active",
    // Optional: auto-create linked login account
    bool CreateUserAccount = false,
    string? Username = null,
    string? Password = null,
    string? RoleName = "Employee"
);

public record UpdateEmployeeDto(
    [Required, MinLength(2), MaxLength(120)] string FullName,
    [Required, EmailAddress, MaxLength(150)] string Email,
    [MaxLength(30)] string? Phone,
    [MaxLength(300)] string? Address,
    [Range(1, int.MaxValue)] int DepartmentId,
    int? DesignationId,
    DateOnly? JoiningDate,
    string? EmploymentStatus = "Active"
);

public record UpdateEmployeeStatusDto(bool IsActive, string? EmploymentStatus = null);

// ==================== DEPARTMENTS & DESIGNATIONS ====================
public record CreateDepartmentDto(
    [Required, MinLength(2), MaxLength(100)] string Name,
    [Required, MinLength(2), MaxLength(20)] string Code,
    [MaxLength(300)] string? Description,
    int? ManagerUserId = null
);

public record UpdateDepartmentDto(
    [Required, MinLength(2), MaxLength(100)] string Name,
    [Required, MinLength(2), MaxLength(20)] string Code,
    [MaxLength(300)] string? Description,
    int? ManagerUserId = null,
    bool IsActive = true
);

public record CreateDesignationDto(
    [Required, MinLength(2), MaxLength(100)] string Title,
    int? DepartmentId = null,
    [MaxLength(40)] string? Level = null
);

// ==================== ROLES & PERMISSIONS ====================
public record CreateRoleDto(
    [Required, MinLength(2), MaxLength(60)] string Name,
    [MaxLength(250)] string? Description
);

public record UpdateRoleDto(
    [Required, MinLength(2), MaxLength(60)] string Name,
    [MaxLength(250)] string? Description
);

public record UpdateRolePermissionsDto([Required] List<int> PermissionIds);
public record UpdateUserRolesDto([Required] List<int> RoleIds);

// ==================== ATTENDANCE ====================
public record CheckInDto(string? Notes = null);
public record CheckOutDto(string? Notes = null);

public record AttendanceCorrectionRequestDto(
    [Range(1, int.MaxValue)] int AttendanceId,
    DateTime? RequestedCheckIn,
    DateTime? RequestedCheckOut,
    string? RequestedStatus,
    [Required, MinLength(5), MaxLength(400)] string Reason
);

public record ReviewCorrectionDto(
    [Required] string Decision, // Approved | Rejected
    [MaxLength(300)] string? Comment = null
);

// ==================== LEAVES ====================
public record CreateLeaveRequestDto(
    [Range(1, int.MaxValue)] int LeaveTypeId,
    DateOnly StartDate,
    DateOnly EndDate,
    [Required, MinLength(5), MaxLength(500)] string Reason
);

public record LeaveDecisionDto([MaxLength(300)] string? Comment = null);
