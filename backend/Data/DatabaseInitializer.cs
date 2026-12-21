using HelloBuddy.Authorization;
using HelloBuddy.Models;
using HelloBuddy.Services;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace HelloBuddy.Data;

public static class DatabaseInitializer
{
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration config, ILogger logger)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<HelloBuddyDbContext>();
        var security = scope.ServiceProvider.GetRequiredService<SecurityService>();

        var connStr = config.GetConnectionString("DefaultConnection")
            ?? "Server=localhost;Database=HelloBuddyDB;Trusted_Connection=True;TrustServerCertificate=True;";

        try
        {
            // 1. Ensure HelloBuddyDB database exists and schema is created via EF Core / SQL
            await EnsureDatabaseAndSchemaAsync(db, connStr, logger);

            // 2. Seed core Roles & Permissions
            await SeedRolesAndPermissionsAsync(db);

            // 3. Seed Departments, Designations & Leave Types
            await SeedReferenceDataAsync(db);

            // 4. Safely migrate existing users from legacy UserAuthDB (read-only copy; never touches UserAuthDB)
            var legacyConnStr = config.GetConnectionString("LegacyUserAuthConnection");
            if (!string.IsNullOrWhiteSpace(legacyConnStr))
            {
                await MigrateLegacyUsersAsync(db, legacyConnStr, logger);
            }

            // 5. Seed safe development accounts if Users table is empty (or ensure HR/Manager dev accounts exist)
            await SeedDevelopmentAccountsAndSampleDataAsync(db, security, logger);

            // 6. Backfill 'OnLeave' attendance rows for any previously approved leave requests
            await BackfillApprovedLeavesToAttendanceAsync(db, logger);

            logger.LogInformation("HelloBuddyDB initialized and verified successfully.");
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Database initialization error: {Message}", ex.Message);
        }
    }

    private static async Task EnsureDatabaseAndSchemaAsync(HelloBuddyDbContext db, string connStr, ILogger logger)
    {
        // Execute create_hellobuddy_db.sql if database doesn't exist yet (gives exact SQL CHECK constraints & indexes)
        var sqlScriptPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "create_hellobuddy_db.sql"));
        if (!File.Exists(sqlScriptPath))
            sqlScriptPath = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "..", "create_hellobuddy_db.sql"));

        if (File.Exists(sqlScriptPath))
        {
            var masterBuilder = new SqlConnectionStringBuilder(connStr) { InitialCatalog = "master" };
            var script = await File.ReadAllTextAsync(sqlScriptPath);
            var batches = script.Split(new[] { "\nGO\r\n", "\nGO\n", "\r\nGO\r\n", "\r\nGO\n" }, StringSplitOptions.RemoveEmptyEntries);

            await using var masterConn = new SqlConnection(masterBuilder.ConnectionString);
            await masterConn.OpenAsync();
            foreach (var rawBatch in batches)
            {
                var batch = rawBatch.Trim();
                if (string.IsNullOrWhiteSpace(batch)) continue;
                await using var cmd = new SqlCommand(batch, masterConn);
                await cmd.ExecuteNonQueryAsync();
            }
            logger.LogInformation("Executed create_hellobuddy_db.sql idempotently.");
        }
        else
        {
            await db.Database.EnsureCreatedAsync();
        }
    }

    private static async Task SeedRolesAndPermissionsAsync(HelloBuddyDbContext db)
    {
        // Permissions
        foreach (var def in AppPermissions.Definitions)
        {
            if (!await db.Permissions.AnyAsync(p => p.Name == def.Name))
            {
                db.Permissions.Add(new Permission
                {
                    Name = def.Name,
                    Category = def.Category,
                    Description = def.Description
                });
            }
        }
        await db.SaveChangesAsync();

        // System Roles
        var roleDefs = new (string Name, string Description)[]
        {
            (SystemRoles.SuperAdmin, "Full administrative access across all modules and security controls"),
            (SystemRoles.HrManager, "Manages employees, departments, attendance, leaves, and HR reports"),
            (SystemRoles.DepartmentManager, "Views team data, manages attendance corrections, and approves leaves"),
            (SystemRoles.Employee, "Personal profile, daily check-in/out, leave requests, and own sessions")
        };

        foreach (var rd in roleDefs)
        {
            if (!await db.Roles.AnyAsync(r => r.Name == rd.Name))
            {
                db.Roles.Add(new Role
                {
                    Name = rd.Name,
                    Description = rd.Description,
                    IsSystem = true,
                    CreatedAt = DateTime.UtcNow
                });
            }
        }
        await db.SaveChangesAsync();

        // Map default permissions (only if a role currently has zero mappings)
        var allPerms = await db.Permissions.ToDictionaryAsync(p => p.Name, p => p.Id);
        var roles = await db.Roles.Include(r => r.RolePermissions).ToListAsync();

        var matrix = new Dictionary<string, string[]>
        {
            [SystemRoles.SuperAdmin] = AppPermissions.Definitions.Select(d => d.Name).ToArray(),
            [SystemRoles.HrManager] = new[]
            {
                AppPermissions.ViewEmployees, AppPermissions.CreateEmployee, AppPermissions.UpdateEmployee,
                AppPermissions.ManageDepartments, AppPermissions.ViewAttendance, AppPermissions.ManageAttendance,
                AppPermissions.ApplyLeave, AppPermissions.ApproveLeave, AppPermissions.ViewReports
            },
            [SystemRoles.DepartmentManager] = new[]
            {
                AppPermissions.ViewEmployees, AppPermissions.ViewAttendance, AppPermissions.ManageAttendance,
                AppPermissions.ApplyLeave, AppPermissions.ApproveLeave, AppPermissions.ViewReports
            },
            [SystemRoles.Employee] = new[]
            {
                AppPermissions.ApplyLeave
            }
        };

        bool added = false;
        foreach (var role in roles)
        {
            if (role.RolePermissions.Count > 0) continue;
            if (!matrix.TryGetValue(role.Name, out var permNames)) continue;
            foreach (var pname in permNames)
            {
                if (allPerms.TryGetValue(pname, out var pid))
                {
                    db.RolePermissions.Add(new RolePermission { RoleId = role.Id, PermissionId = pid });
                    added = true;
                }
            }
        }
        if (added) await db.SaveChangesAsync();
    }

    private static async Task SeedReferenceDataAsync(HelloBuddyDbContext db)
    {
        // Departments
        var defaultDepts = new (string Name, string Code, string Desc)[]
        {
            ("Administration", "ADMIN", "Executive leadership and system administration"),
            ("Human Resources", "HR", "Talent acquisition, culture, attendance, and employee relations"),
            ("Engineering", "ENG", "Software development, architecture, and infrastructure"),
            ("Quality Assurance", "QA", "Manual, automated, security, and regression testing"),
            ("Finance", "FIN", "Accounting, budgeting, and payroll operations"),
            ("Operations", "OPS", "Business operations and customer support")
        };

        foreach (var d in defaultDepts)
        {
            if (!await db.Departments.AnyAsync(x => x.Code == d.Code))
            {
                db.Departments.Add(new Department
                {
                    Name = d.Name,
                    Code = d.Code,
                    Description = d.Desc,
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                });
            }
        }
        await db.SaveChangesAsync();

        var deptsByCode = await db.Departments.ToDictionaryAsync(d => d.Code, d => d.Id);

        // Designations
        var defaultDesigs = new (string Title, string DeptCode, string Level)[]
        {
            ("System Administrator", "ADMIN", "Lead"),
            ("HR Manager", "HR", "Manager"),
            ("HR Executive", "HR", "Mid"),
            ("Department Manager", "ENG", "Manager"),
            ("Senior Software Engineer", "ENG", "Senior"),
            ("Software Engineer", "ENG", "Mid"),
            ("Junior Software Engineer", "ENG", "Junior"),
            ("SQA Engineer", "QA", "Mid"),
            ("Accountant", "FIN", "Mid"),
            ("Operations Specialist", "OPS", "Mid")
        };

        foreach (var ds in defaultDesigs)
        {
            if (!await db.Designations.AnyAsync(x => x.Title == ds.Title))
            {
                db.Designations.Add(new Designation
                {
                    Title = ds.Title,
                    DepartmentId = deptsByCode.GetValueOrDefault(ds.DeptCode),
                    Level = ds.Level,
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                });
            }
        }
        await db.SaveChangesAsync();

        // Leave Types
        var defaultLeaveTypes = new (string Name, string Code, int Days, bool Paid, string Desc)[]
        {
            ("Annual Leave", "ANNUAL", 18, true, "Paid annual vacation leave"),
            ("Sick Leave", "SICK", 12, true, "Paid medical and health recovery leave"),
            ("Casual Leave", "CASUAL", 10, true, "Short-notice personal or emergency leave"),
            ("Parental Leave", "PARENTAL", 60, true, "Maternity or paternity leave"),
            ("Unpaid Leave", "UNPAID", 30, false, "Approved unpaid leave of absence")
        };

        foreach (var lt in defaultLeaveTypes)
        {
            if (!await db.LeaveTypes.AnyAsync(x => x.Code == lt.Code))
            {
                db.LeaveTypes.Add(new LeaveType
                {
                    Name = lt.Name,
                    Code = lt.Code,
                    DefaultDaysPerYear = lt.Days,
                    IsPaid = lt.Paid,
                    Description = lt.Desc,
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                });
            }
        }
        await db.SaveChangesAsync();
    }

    private static async Task MigrateLegacyUsersAsync(HelloBuddyDbContext db, string legacyConnStr, ILogger logger)
    {
        try
        {
            await using var conn = new SqlConnection(legacyConnStr);
            await conn.OpenAsync();

            const string sql = "SELECT Username, FullName, Email, PasswordHash, PasswordSalt, Role, IsActive, CreatedAt FROM Users;";
            await using var cmd = new SqlCommand(sql, conn);
            await using var reader = await cmd.ExecuteReaderAsync();

            var adminRole = await db.Roles.FirstAsync(r => r.Name == SystemRoles.SuperAdmin);
            var empRole = await db.Roles.FirstAsync(r => r.Name == SystemRoles.Employee);
            var adminDept = await db.Departments.FirstAsync(d => d.Code == "ADMIN");
            var engDept = await db.Departments.FirstAsync(d => d.Code == "ENG");
            var sysDesig = await db.Designations.FirstOrDefaultAsync(d => d.Title == "System Administrator");
            var seDesig = await db.Designations.FirstOrDefaultAsync(d => d.Title == "Software Engineer");

            int migrated = 0;
            while (await reader.ReadAsync())
            {
                var username = reader.GetString(0).Trim();
                if (await db.Users.AnyAsync(u => u.Username.ToLower() == username.ToLower()))
                    continue;

                var fullName = reader.IsDBNull(1) ? username : reader.GetString(1);
                var email = reader.IsDBNull(2) ? null : reader.GetString(2);
                if (!string.IsNullOrWhiteSpace(email) && await db.Users.AnyAsync(u => u.Email != null && u.Email.ToLower() == email.ToLower()))
                    email = null;

                var hash = reader.GetString(3);
                var salt = reader.GetString(4);
                var legacyRole = reader.GetString(5);
                var isActive = reader.GetBoolean(6);
                var createdAt = DateTime.SpecifyKind(reader.GetDateTime(7), DateTimeKind.Utc);
                bool isAdmin = legacyRole.Equals("admin", StringComparison.OrdinalIgnoreCase);

                var user = new User
                {
                    Username = username,
                    FullName = fullName,
                    Email = email,
                    PasswordHash = hash,
                    PasswordSalt = salt,
                    LegacyRole = isAdmin ? SystemRoles.SuperAdmin : SystemRoles.Employee,
                    IsActive = isActive,
                    CreatedAt = createdAt
                };
                db.Users.Add(user);
                await db.SaveChangesAsync();

                db.UserRoles.Add(new UserRole
                {
                    UserId = user.Id,
                    RoleId = isAdmin ? adminRole.Id : empRole.Id,
                    AssignedAt = DateTime.UtcNow
                });

                // Link an existing orphaned Employee record if one matches by email; otherwise create a new linked Employee
                var empEmail = email ?? (username.Contains('@') ? username : $"{SanitizeCode(username)}@hellobuddy.local");
                var existingEmp = await db.Employees.FirstOrDefaultAsync(e => e.UserId == null && e.Email.ToLower() == empEmail.ToLower());
                if (existingEmp is not null)
                {
                    existingEmp.UserId = user.Id;
                    existingEmp.UpdatedAt = DateTime.UtcNow;
                    await db.SaveChangesAsync();
                    await InitEmployeeLeaveBalancesAsync(db, existingEmp.Id, DateTime.UtcNow.Year);
                }
                else
                {
                    if (await db.Employees.AnyAsync(e => e.Email.ToLower() == empEmail.ToLower()))
                        empEmail = $"{SanitizeCode(username)}_{user.Id}@hellobuddy.local";

                    var empCode = await GenerateNextEmployeeCodeAsync(db);
                    var employee = new Employee
                    {
                        EmployeeCode = empCode,
                        FullName = fullName,
                        Email = empEmail,
                        DepartmentId = isAdmin ? adminDept.Id : engDept.Id,
                        DesignationId = isAdmin ? sysDesig?.Id : seDesig?.Id,
                        UserId = user.Id,
                        JoiningDate = DateOnly.FromDateTime(createdAt),
                        EmploymentStatus = isActive ? "Active" : "Inactive",
                        IsActive = isActive,
                        CreatedAt = createdAt
                    };
                    db.Employees.Add(employee);
                    await db.SaveChangesAsync();

                    await InitEmployeeLeaveBalancesAsync(db, employee.Id, DateTime.UtcNow.Year);
                }
                migrated++;
            }

            if (migrated > 0)
            {
                db.AuditLogs.Add(new AuditLog
                {
                    Username = "system",
                    Action = "LEGACY_MIGRATION",
                    EntityType = "User",
                    Details = $"Migrated {migrated} user account(s) from UserAuthDB into HelloBuddyDB without altering legacy data.",
                    IpAddress = "127.0.0.1",
                    CreatedAt = DateTime.UtcNow
                });
                await db.SaveChangesAsync();
                logger.LogInformation("Safely migrated {Count} user(s) from UserAuthDB into HelloBuddyDB.", migrated);
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning("Legacy UserAuthDB migration skipped: {Message}", ex.Message);
        }
    }

    private static async Task SeedDevelopmentAccountsAndSampleDataAsync(HelloBuddyDbContext db, SecurityService security, ILogger logger)
    {
        var roles = await db.Roles.ToDictionaryAsync(r => r.Name, r => r.Id);
        var depts = await db.Departments.ToDictionaryAsync(d => d.Code, d => d.Id);
        var desigs = await db.Designations.ToDictionaryAsync(d => d.Title, d => d.Id);

        // Safe development accounts (only created if username does not already exist)
        var devUsers = new (string Username, string Password, string FullName, string Email, string Role, string Dept, string Desig)[]
        {
            ("superadmin", "Admin@123", "Super Administrator", "superadmin@hellobuddy.local", SystemRoles.SuperAdmin, "ADMIN", "System Administrator"),
            ("hrmanager", "HrPass@123", "Ayesha Rahman", "hr@hellobuddy.local", SystemRoles.HrManager, "HR", "HR Manager"),
            ("deptmanager", "MgrPass@123", "Tanvir Ahmed", "manager@hellobuddy.local", SystemRoles.DepartmentManager, "ENG", "Department Manager"),
            ("employee1", "EmpPass@123", "Nadia Islam", "nadia@hellobuddy.local", SystemRoles.Employee, "QA", "SQA Engineer")
        };

        foreach (var du in devUsers)
        {
            if (await db.Users.AnyAsync(u => u.Username.ToLower() == du.Username.ToLower()))
                continue;

            var (hash, salt) = security.HashPassword(du.Password);
            var user = new User
            {
                Username = du.Username,
                FullName = du.FullName,
                Email = du.Email,
                PasswordHash = hash,
                PasswordSalt = salt,
                LegacyRole = du.Role,
                IsActive = true,
                CreatedAt = DateTime.UtcNow
            };
            db.Users.Add(user);
            await db.SaveChangesAsync();

            if (roles.TryGetValue(du.Role, out var rid))
            {
                db.UserRoles.Add(new UserRole { UserId = user.Id, RoleId = rid, AssignedAt = DateTime.UtcNow });
            }

            if (!await db.Employees.AnyAsync(e => e.Email.ToLower() == du.Email.ToLower()))
            {
                var emp = new Employee
                {
                    EmployeeCode = await GenerateNextEmployeeCodeAsync(db),
                    FullName = du.FullName,
                    Email = du.Email,
                    Phone = "+880-1700-00000" + user.Id,
                    Address = "Dhaka, Bangladesh",
                    DepartmentId = depts.GetValueOrDefault(du.Dept, depts.Values.First()),
                    DesignationId = desigs.TryGetValue(du.Desig, out var did) ? did : null,
                    UserId = user.Id,
                    JoiningDate = DateOnly.FromDateTime(DateTime.UtcNow.AddMonths(-6)),
                    EmploymentStatus = "Active",
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                };
                db.Employees.Add(emp);
                await db.SaveChangesAsync();
                await InitEmployeeLeaveBalancesAsync(db, emp.Id, DateTime.UtcNow.Year);
            }

            if (du.Username == "deptmanager" && depts.TryGetValue("ENG", out var engDeptId))
            {
                var engDept = await db.Departments.FindAsync(engDeptId);
                if (engDept is not null && engDept.ManagerUserId is null)
                    engDept.ManagerUserId = user.Id;
            }

            await db.SaveChangesAsync();
            logger.LogInformation("Seeded development account '{Username}' ({Role}).", du.Username, du.Role);
        }
    }

    public static async Task<string> GenerateNextEmployeeCodeAsync(HelloBuddyDbContext db)
    {
        var year = DateTime.UtcNow.Year;
        var prefix = $"HB-{year}-";
        var existing = await db.Employees
            .Where(e => e.EmployeeCode.StartsWith(prefix))
            .Select(e => e.EmployeeCode)
            .ToListAsync();

        int maxNum = 0;
        foreach (var code in existing)
        {
            var part = code[prefix.Length..];
            if (int.TryParse(part, out var num) && num > maxNum)
                maxNum = num;
        }
        return $"{prefix}{(maxNum + 1):D4}";
    }

    private static async Task InitEmployeeLeaveBalancesAsync(HelloBuddyDbContext db, int employeeId, int year)
    {
        var types = await db.LeaveTypes.Where(t => t.IsActive).ToListAsync();
        foreach (var lt in types)
        {
            if (!await db.LeaveBalances.AnyAsync(b => b.EmployeeId == employeeId && b.LeaveTypeId == lt.Id && b.Year == year))
            {
                db.LeaveBalances.Add(new LeaveBalance
                {
                    EmployeeId = employeeId,
                    LeaveTypeId = lt.Id,
                    Year = year,
                    AllocatedDays = lt.DefaultDaysPerYear,
                    UsedDays = 0
                });
            }
        }
        await db.SaveChangesAsync();
    }

    private static async Task BackfillApprovedLeavesToAttendanceAsync(HelloBuddyDbContext db, ILogger logger)
    {
        var approvedLeaves = await db.LeaveRequests
            .Include(r => r.LeaveType)
            .Where(r => r.Status == "Approved")
            .ToListAsync();

        int added = 0;
        foreach (var req in approvedLeaves)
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

            var rawNote = $"{req.LeaveType.Name}: {req.Reason}";
            var noteText = rawNote.Length > 300 ? rawNote[..300] : rawNote;

            for (var d = req.StartDate; d <= req.EndDate; d = d.AddDays(1))
            {
                if (hasWeekdays && (d.DayOfWeek == DayOfWeek.Saturday || d.DayOfWeek == DayOfWeek.Sunday))
                    continue;

                var existing = await db.Attendance.FirstOrDefaultAsync(a => a.EmployeeId == req.EmployeeId && a.WorkDate == d);
                if (existing is null)
                {
                    db.Attendance.Add(new Attendance
                    {
                        EmployeeId = req.EmployeeId,
                        WorkDate = d,
                        Status = "OnLeave",
                        Notes = noteText,
                        CreatedAt = DateTime.UtcNow
                    });
                    added++;
                }
            }
        }

        if (added > 0)
        {
            await db.SaveChangesAsync();
            logger.LogInformation("Backfilled {Count} OnLeave attendance record(s) from approved leaves.", added);
        }
    }

    private static string SanitizeCode(string input)
    {
        var chars = input.ToLowerInvariant().Where(c => char.IsLetterOrDigit(c) || c == '_' || c == '-').ToArray();
        return chars.Length > 0 ? new string(chars) : "user";
    }
}
