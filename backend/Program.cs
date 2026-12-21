using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.FileProviders;

var builder = WebApplication.CreateBuilder(args);

// Enable CORS so the frontend works from Live Server (port 5500), localhost:5000, etc.
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

var app = builder.Build();

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Server=localhost;Database=UserAuthDB;Trusted_Connection=True;TrustServerCertificate=True;";

const int PasswordIterations = 100_000;
const int SaltSize = 16;
const int HashSize = 32;
const int MaxFailedAttempts = 5;
const int LockoutMinutes = 15;
const int SessionLifetimeMinutes = 30;
const int ExtendedSessionMinutes = 120;

// Ensure database schema is up to date on startup (non-fatal if SQL Server isn't reachable yet)
await EnsureDatabaseSchemaAsync(connectionString, app.Logger);

app.UseCors("AllowFrontend");

// Security & Anti-Cache (bfcache prevention) headers middleware
app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";

    var path = context.Request.Path.Value?.ToLowerInvariant() ?? string.Empty;

    // Block direct static access to backend source, config, SQL scripts, and dotfiles
    if (path.StartsWith("/backend") ||
        path.StartsWith("/.git") ||
        path.StartsWith("/.vercel") ||
        path.StartsWith("/api/_") ||
        path.EndsWith(".sql") ||
        path.EndsWith(".bat") ||
        path.EndsWith(".csproj") ||
        path.EndsWith(".cs") ||
        path.EndsWith(".json") && !path.StartsWith("/api/"))
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }

    if (path.StartsWith("/api/") ||
        path == "/" ||
        path.EndsWith(".html") ||
        path.EndsWith("/admin") ||
        path.EndsWith("/user") ||
        path.EndsWith("/index"))
    {
        headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0";
        headers["Pragma"] = "no-cache";
        headers["Expires"] = "0";
    }

    await next();
});

// Serve frontend files from parent directory
var projectDirectory = Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, ".."));
if (Directory.Exists(projectDirectory))
{
    var fileProvider = new PhysicalFileProvider(projectDirectory);
    app.UseDefaultFiles(new DefaultFilesOptions
    {
        FileProvider = fileProvider,
        DefaultFileNames = new List<string> { "index.html" }
    });
    app.UseStaticFiles(new StaticFileOptions
    {
        FileProvider = fileProvider,
        OnPrepareResponse = ctx =>
        {
            var ext = Path.GetExtension(ctx.File.Name).ToLowerInvariant();
            if (ext == ".html")
            {
                ctx.Context.Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0";
                ctx.Context.Response.Headers["Pragma"] = "no-cache";
                ctx.Context.Response.Headers["Expires"] = "0";
            }
        }
    });
}

// ========================================================
// HEALTH CHECK ENDPOINT
// ========================================================
app.MapGet("/api/health", async () =>
{
    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT
                @@SERVERNAME,
                DB_NAME(),
                (SELECT COUNT(1) FROM Users),
                (SELECT COUNT(1) FROM Users WHERE LOWER(Role) = 'admin'),
                (SELECT COUNT(1) FROM UserSessions WHERE IsRevoked = 0 AND ExpiresAt > SYSUTCDATETIME());";

        await using var cmd = new SqlCommand(sql, connection);
        await using var reader = await cmd.ExecuteReaderAsync();
        if (await reader.ReadAsync())
        {
            return Results.Ok(new
            {
                status = "Connected",
                mode = "mssql",
                server = reader.GetString(0),
                database = reader.GetString(1),
                registeredUsersCount = reader.GetInt32(2),
                adminCount = reader.GetInt32(3),
                activeSessionsCount = reader.GetInt32(4)
            });
        }
        return Results.Ok(new { status = "Connected", mode = "mssql" });
    }
    catch (Exception ex)
    {
        return Results.Json(new
        {
            status = "Disconnected",
            mode = "mssql",
            message = $"Database connection failed: {ex.Message}"
        }, statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

// ========================================================
// REGISTRATION ENDPOINT (POST /api/auth/register)
// ========================================================
app.MapPost("/api/auth/register", async (HttpContext http, RegisterRequest request) =>
{
    var validationError = ValidateNewUserInput(request.Username, request.Password, request.ConfirmPassword, request.Email);
    if (validationError is not null)
        return Results.BadRequest(new { message = validationError });

    var username = request.Username!.Trim();
    var fullName = CleanOptional(request.FullName, 120);
    var email = CleanOptional(request.Email, 150);
    var role = NormalizeRole(request.Role);
    var ip = GetClientIp(http);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        // Check if username already exists
        const string checkSql = "SELECT COUNT(1) FROM Users WHERE LOWER(Username) = LOWER(@Username)";
        await using (var checkCmd = new SqlCommand(checkSql, connection))
        {
            checkCmd.Parameters.AddWithValue("@Username", username);
            var count = Convert.ToInt32(await checkCmd.ExecuteScalarAsync());
            if (count > 0)
            {
                return Results.Conflict(new { message = "This username or email is already registered." });
            }
        }

        var (hashBase64, saltBase64) = HashPassword(request.Password!);

        const string insertSql = @"
            INSERT INTO Users (Username, FullName, Email, PasswordHash, PasswordSalt, Role, IsActive, CreatedAt)
            OUTPUT INSERTED.Id, INSERTED.CreatedAt
            VALUES (@Username, @FullName, @Email, @PasswordHash, @PasswordSalt, @Role, 1, SYSUTCDATETIME());";

        int newUserId;
        DateTime createdAt;
        await using (var insertCmd = new SqlCommand(insertSql, connection))
        {
            insertCmd.Parameters.AddWithValue("@Username", username);
            insertCmd.Parameters.AddWithValue("@FullName", DbNullable(fullName));
            insertCmd.Parameters.AddWithValue("@Email", DbNullable(email));
            insertCmd.Parameters.AddWithValue("@PasswordHash", hashBase64);
            insertCmd.Parameters.AddWithValue("@PasswordSalt", saltBase64);
            insertCmd.Parameters.AddWithValue("@Role", role);

            await using var reader = await insertCmd.ExecuteReaderAsync();
            await reader.ReadAsync();
            newUserId = reader.GetInt32(0);
            createdAt = ToUtc(reader.GetDateTime(1));
        }

        await WriteAuditLogAsync(connection, newUserId, username, "REGISTER",
            $"Account registered with role '{role}'.", ip);

        return Results.Created($"/api/admin/users/{newUserId}", new
        {
            message = $"Registration successful as {role.ToUpperInvariant()}! Welcome aboard.",
            id = newUserId,
            username,
            role,
            createdAt
        });
    }
    catch (SqlException ex) when (ex.Number is 2627 or 2601)
    {
        return Results.Conflict(new { message = "This username or email is already registered." });
    }
    catch (SqlException ex)
    {
        return Results.Problem($"SQL Server error: {ex.Message}");
    }
    catch (Exception ex)
    {
        return Results.Problem($"An unexpected error occurred: {ex.Message}");
    }
});

// ========================================================
// LOGIN ENDPOINT (POST /api/auth/login)
// ========================================================
app.MapPost("/api/auth/login", async (HttpContext http, LoginRequest request) =>
{
    if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        return Results.BadRequest(new { message = "Username and password are required." });

    var username = request.Username.Trim();
    var ip = GetClientIp(http);
    var userAgent = CleanOptional(http.Request.Headers.UserAgent.ToString(), 255);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string selectSql = @"
            SELECT Id, Username, FullName, Email, PasswordHash, PasswordSalt, Role,
                   IsActive, FailedLoginAttempts, LockoutUntil, TwoFactorEnabled, LoginAlertsEnabled, CreatedAt
            FROM Users
            WHERE LOWER(Username) = LOWER(@Username);";

        int userId;
        string dbUsername, storedHashBase64, storedSaltBase64, role;
        string? fullName, email;
        bool isActive, twoFactorEnabled, loginAlertsEnabled;
        int failedAttempts;
        DateTime? lockoutUntil;
        DateTime createdAt;

        await using (var cmd = new SqlCommand(selectSql, connection))
        {
            cmd.Parameters.AddWithValue("@Username", username);
            await using var reader = await cmd.ExecuteReaderAsync();
            if (!await reader.ReadAsync())
            {
                await reader.CloseAsync();
                await WriteAuditLogAsync(connection, null, username, "LOGIN_FAILED",
                    "Unknown username attempted login.", ip);
                return Results.Json(new { message = "Invalid username or password." }, statusCode: 401);
            }

            userId = reader.GetInt32(0);
            dbUsername = reader.GetString(1);
            fullName = reader.IsDBNull(2) ? null : reader.GetString(2);
            email = reader.IsDBNull(3) ? null : reader.GetString(3);
            storedHashBase64 = reader.GetString(4);
            storedSaltBase64 = reader.GetString(5);
            role = NormalizeRole(reader.GetString(6));
            isActive = reader.GetBoolean(7);
            failedAttempts = reader.GetInt32(8);
            lockoutUntil = reader.IsDBNull(9) ? null : ToUtc(reader.GetDateTime(9));
            twoFactorEnabled = reader.GetBoolean(10);
            loginAlertsEnabled = reader.GetBoolean(11);
            createdAt = ToUtc(reader.GetDateTime(12));
        }

        if (!isActive)
        {
            await WriteAuditLogAsync(connection, userId, dbUsername, "LOGIN_BLOCKED",
                "Disabled account attempted login.", ip);
            return Results.Json(new
            {
                message = "Your account has been disabled. Please contact an administrator."
            }, statusCode: 403);
        }

        if (lockoutUntil.HasValue && lockoutUntil.Value > DateTime.UtcNow)
        {
            var minsLeft = Math.Max(1, (int)Math.Ceiling((lockoutUntil.Value - DateTime.UtcNow).TotalMinutes));
            await WriteAuditLogAsync(connection, userId, dbUsername, "LOGIN_BLOCKED",
                $"Locked account attempted login ({minsLeft} min remaining).", ip);
            return Results.Json(new
            {
                message = $"Account temporarily locked due to multiple failed attempts. Try again in {minsLeft} minute(s)."
            }, statusCode: 423);
        }

        var passwordValid = VerifyPassword(request.Password, storedHashBase64, storedSaltBase64);
        if (!passwordValid)
        {
            var newAttempts = failedAttempts + 1;
            DateTime? newLockout = newAttempts >= MaxFailedAttempts
                ? DateTime.UtcNow.AddMinutes(LockoutMinutes)
                : null;

            const string failSql = @"
                UPDATE Users
                SET FailedLoginAttempts = @Attempts,
                    LockoutUntil = @LockoutUntil
                WHERE Id = @Id;";
            await using (var failCmd = new SqlCommand(failSql, connection))
            {
                failCmd.Parameters.AddWithValue("@Attempts", newAttempts);
                failCmd.Parameters.AddWithValue("@LockoutUntil", newLockout.HasValue ? newLockout.Value : DBNull.Value);
                failCmd.Parameters.AddWithValue("@Id", userId);
                await failCmd.ExecuteNonQueryAsync();
            }

            if (newLockout.HasValue)
            {
                await WriteAuditLogAsync(connection, userId, dbUsername, "ACCOUNT_LOCKED",
                    $"Account locked for {LockoutMinutes} minutes after {newAttempts} failed attempts.", ip);
                return Results.Json(new
                {
                    message = $"Too many failed attempts. Account locked for {LockoutMinutes} minutes."
                }, statusCode: 423);
            }

            var remaining = MaxFailedAttempts - newAttempts;
            await WriteAuditLogAsync(connection, userId, dbUsername, "LOGIN_FAILED",
                $"Invalid password ({remaining} attempt(s) left before lockout).", ip);
            return Results.Json(new
            {
                message = $"Invalid username or password. {remaining} attempt(s) remaining before temporary lockout."
            }, statusCode: 401);
        }

        // Password verified — reset failed attempts and update LastLoginAt
        var nowUtc = DateTime.UtcNow;
        var lifetimeMinutes = request.RememberMe ? ExtendedSessionMinutes : SessionLifetimeMinutes;
        var expiresAt = nowUtc.AddMinutes(lifetimeMinutes);

        const string resetSql = @"
            UPDATE Users
            SET FailedLoginAttempts = 0,
                LockoutUntil = NULL,
                LastLoginAt = @Now
            WHERE Id = @Id;";
        await using (var resetCmd = new SqlCommand(resetSql, connection))
        {
            resetCmd.Parameters.AddWithValue("@Now", nowUtc);
            resetCmd.Parameters.AddWithValue("@Id", userId);
            await resetCmd.ExecuteNonQueryAsync();
        }

        // Create real server-side session token (store only SHA-256 hash in SQL Server)
        var rawToken = GenerateSecureToken();
        var tokenHash = HashToken(rawToken);

        const string sessionSql = @"
            INSERT INTO UserSessions (UserId, TokenHash, CreatedAt, LastActivityAt, ExpiresAt, IpAddress, UserAgent, IsRevoked)
            VALUES (@UserId, @TokenHash, @Now, @Now, @ExpiresAt, @IpAddress, @UserAgent, 0);";
        await using (var sessCmd = new SqlCommand(sessionSql, connection))
        {
            sessCmd.Parameters.AddWithValue("@UserId", userId);
            sessCmd.Parameters.AddWithValue("@TokenHash", tokenHash);
            sessCmd.Parameters.AddWithValue("@Now", nowUtc);
            sessCmd.Parameters.AddWithValue("@ExpiresAt", expiresAt);
            sessCmd.Parameters.AddWithValue("@IpAddress", DbNullable(ip));
            sessCmd.Parameters.AddWithValue("@UserAgent", DbNullable(userAgent));
            await sessCmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, userId, dbUsername, "LOGIN_SUCCESS",
            $"Authenticated as '{role}'. Session expires in {lifetimeMinutes} min.", ip);

        return Results.Ok(new
        {
            message = "Login successful! Welcome back.",
            token = rawToken,
            expiresAt,
            username = dbUsername,
            role,
            user = new
            {
                id = userId,
                username = dbUsername,
                fullName,
                email,
                role,
                isActive,
                twoFactorEnabled,
                loginAlertsEnabled,
                lastLoginAt = nowUtc,
                createdAt
            }
        });
    }
    catch (SqlException ex)
    {
        return Results.Problem($"SQL Server error: {ex.Message}");
    }
    catch (Exception ex)
    {
        return Results.Problem($"An unexpected error occurred: {ex.Message}");
    }
});

// ========================================================
// LOGOUT ENDPOINT (POST /api/auth/logout)
// ========================================================
app.MapPost("/api/auth/logout", async (HttpContext http, LogoutRequest? request) =>
{
    var rawToken = ExtractBearerToken(http);
    if (string.IsNullOrEmpty(rawToken))
        return Results.Ok(new { message = "Logged out." });

    var tokenHash = HashToken(rawToken);
    var reason = CleanOptional(request?.Reason, 80) ?? "LOGOUT";
    var ip = GetClientIp(http);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        int? userId = null;
        string? username = null;

        const string findSql = @"
            SELECT s.UserId, u.Username
            FROM UserSessions s
            JOIN Users u ON u.Id = s.UserId
            WHERE s.TokenHash = @TokenHash AND s.IsRevoked = 0;";
        await using (var findCmd = new SqlCommand(findSql, connection))
        {
            findCmd.Parameters.AddWithValue("@TokenHash", tokenHash);
            await using var reader = await findCmd.ExecuteReaderAsync();
            if (await reader.ReadAsync())
            {
                userId = reader.GetInt32(0);
                username = reader.GetString(1);
            }
        }

        const string revokeSql = "UPDATE UserSessions SET IsRevoked = 1 WHERE TokenHash = @TokenHash;";
        await using (var revokeCmd = new SqlCommand(revokeSql, connection))
        {
            revokeCmd.Parameters.AddWithValue("@TokenHash", tokenHash);
            await revokeCmd.ExecuteNonQueryAsync();
        }

        if (userId.HasValue)
        {
            var action = reason.Equals("back_forward", StringComparison.OrdinalIgnoreCase)
                ? "SESSION_REVOKED"
                : reason.Equals("timeout", StringComparison.OrdinalIgnoreCase)
                    ? "SESSION_TIMEOUT"
                    : "LOGOUT";
            var details = reason.Equals("back_forward", StringComparison.OrdinalIgnoreCase)
                ? "Session automatically revoked on browser back/forward navigation."
                : reason.Equals("timeout", StringComparison.OrdinalIgnoreCase)
                    ? "Session ended due to inactivity timeout."
                    : "User signed out explicitly.";

            await WriteAuditLogAsync(connection, userId, username, action, details, ip);
        }

        return Results.Ok(new { message = "Logged out and session revoked." });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Logout error: {ex.Message}");
    }
});

// ========================================================
// CURRENT SESSION / PROFILE (GET /api/auth/me)
// ========================================================
app.MapGet("/api/auth/me", async (HttpContext http) =>
{
    var auth = await AuthenticateAsync(http, connectionString, touchSession: true);
    if (auth is null)
        return Results.Json(new { message = "Session expired or invalid. Please log in again." }, statusCode: 401);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string countSql = @"
            SELECT COUNT(1) FROM UserSessions
            WHERE UserId = @UserId AND IsRevoked = 0 AND ExpiresAt > SYSUTCDATETIME();";
        int activeSessionsCount;
        await using (var cmd = new SqlCommand(countSql, connection))
        {
            cmd.Parameters.AddWithValue("@UserId", auth.UserId);
            activeSessionsCount = Convert.ToInt32(await cmd.ExecuteScalarAsync());
        }

        return Results.Ok(new
        {
            user = new
            {
                id = auth.UserId,
                username = auth.Username,
                fullName = auth.FullName,
                email = auth.Email,
                role = auth.Role,
                isActive = auth.IsActive,
                twoFactorEnabled = auth.TwoFactorEnabled,
                loginAlertsEnabled = auth.LoginAlertsEnabled,
                lastLoginAt = auth.LastLoginAt,
                createdAt = auth.CreatedAt
            },
            session = new
            {
                id = auth.SessionId,
                createdAt = auth.SessionCreatedAt,
                expiresAt = auth.SessionExpiresAt,
                activeSessionsCount
            }
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not fetch profile: {ex.Message}");
    }
});

// ========================================================
// CHANGE PASSWORD (POST /api/auth/change-password)
// ========================================================
app.MapPost("/api/auth/change-password", async (HttpContext http, ChangePasswordRequest request) =>
{
    var auth = await AuthenticateAsync(http, connectionString);
    if (auth is null)
        return Results.Json(new { message = "Unauthorized. Please log in again." }, statusCode: 401);

    if (string.IsNullOrEmpty(request.CurrentPassword))
        return Results.BadRequest(new { message = "Current password is required." });

    if (string.IsNullOrEmpty(request.NewPassword) || request.NewPassword.Length < 6)
        return Results.BadRequest(new { message = "New password must be at least 6 characters long." });

    if (request.NewPassword != request.ConfirmPassword)
        return Results.BadRequest(new { message = "New passwords do not match." });

    if (request.CurrentPassword == request.NewPassword)
        return Results.BadRequest(new { message = "New password must be different from your current password." });

    var ip = GetClientIp(http);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        string storedHash, storedSalt;
        const string selectSql = "SELECT PasswordHash, PasswordSalt FROM Users WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(selectSql, connection))
        {
            cmd.Parameters.AddWithValue("@Id", auth.UserId);
            await using var reader = await cmd.ExecuteReaderAsync();
            if (!await reader.ReadAsync())
                return Results.NotFound(new { message = "Account not found." });
            storedHash = reader.GetString(0);
            storedSalt = reader.GetString(1);
        }

        if (!VerifyPassword(request.CurrentPassword, storedHash, storedSalt))
        {
            await WriteAuditLogAsync(connection, auth.UserId, auth.Username, "PASSWORD_CHANGE_FAILED",
                "Incorrect current password provided.", ip);
            return Results.BadRequest(new { message = "Current password is incorrect." });
        }

        var (newHash, newSalt) = HashPassword(request.NewPassword);

        const string updateSql = @"
            UPDATE Users
            SET PasswordHash = @Hash,
                PasswordSalt = @Salt,
                UpdatedAt = SYSUTCDATETIME()
            WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(updateSql, connection))
        {
            cmd.Parameters.AddWithValue("@Hash", newHash);
            cmd.Parameters.AddWithValue("@Salt", newSalt);
            cmd.Parameters.AddWithValue("@Id", auth.UserId);
            await cmd.ExecuteNonQueryAsync();
        }

        // Revoke all OTHER active sessions for security
        const string revokeOthersSql = @"
            UPDATE UserSessions
            SET IsRevoked = 1
            WHERE UserId = @UserId AND Id <> @CurrentSessionId AND IsRevoked = 0;";
        int revokedCount;
        await using (var cmd = new SqlCommand(revokeOthersSql, connection))
        {
            cmd.Parameters.AddWithValue("@UserId", auth.UserId);
            cmd.Parameters.AddWithValue("@CurrentSessionId", auth.SessionId);
            revokedCount = await cmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.UserId, auth.Username, "PASSWORD_CHANGED",
            $"Password updated via PBKDF2 SHA-256. Revoked {revokedCount} other session(s).", ip);

        return Results.Ok(new
        {
            message = "Password updated successfully and secured with PBKDF2 SHA-256!",
            revokedOtherSessions = revokedCount
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not update password: {ex.Message}");
    }
});

// ========================================================
// UPDATE PROFILE & PREFERENCES (PATCH /api/auth/preferences)
// ========================================================
app.MapPatch("/api/auth/preferences", async (HttpContext http, UpdatePreferencesRequest request) =>
{
    var auth = await AuthenticateAsync(http, connectionString);
    if (auth is null)
        return Results.Json(new { message = "Unauthorized. Please log in again." }, statusCode: 401);

    var email = request.Email is null ? auth.Email : CleanOptional(request.Email, 150);
    if (!string.IsNullOrEmpty(email) && !IsValidEmail(email))
        return Results.BadRequest(new { message = "Please enter a valid email address." });

    var fullName = request.FullName is null ? auth.FullName : CleanOptional(request.FullName, 120);
    var loginAlerts = request.LoginAlertsEnabled ?? auth.LoginAlertsEnabled;
    var twoFactor = request.TwoFactorEnabled ?? auth.TwoFactorEnabled;
    var ip = GetClientIp(http);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string updateSql = @"
            UPDATE Users
            SET FullName = @FullName,
                Email = @Email,
                LoginAlertsEnabled = @LoginAlerts,
                TwoFactorEnabled = @TwoFactor,
                UpdatedAt = SYSUTCDATETIME()
            WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(updateSql, connection))
        {
            cmd.Parameters.AddWithValue("@FullName", DbNullable(fullName));
            cmd.Parameters.AddWithValue("@Email", DbNullable(email));
            cmd.Parameters.AddWithValue("@LoginAlerts", loginAlerts);
            cmd.Parameters.AddWithValue("@TwoFactor", twoFactor);
            cmd.Parameters.AddWithValue("@Id", auth.UserId);
            await cmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.UserId, auth.Username, "PREFERENCES_UPDATED",
            $"Updated profile/preferences (LoginAlerts={loginAlerts}, 2FA={twoFactor}).", ip);

        return Results.Ok(new
        {
            message = "Profile & preferences saved to SQL Server.",
            fullName,
            email,
            loginAlertsEnabled = loginAlerts,
            twoFactorEnabled = twoFactor
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not update preferences: {ex.Message}");
    }
});

// ========================================================
// USER ACTIVITY LOGS (GET /api/auth/activity)
// ========================================================
app.MapGet("/api/auth/activity", async (HttpContext http) =>
{
    var auth = await AuthenticateAsync(http, connectionString);
    if (auth is null)
        return Results.Json(new { message = "Unauthorized. Please log in again." }, statusCode: 401);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT TOP 15 Id, Action, Details, IpAddress, CreatedAt
            FROM AuditLogs
            WHERE UserId = @UserId OR LOWER(Username) = LOWER(@Username)
            ORDER BY CreatedAt DESC;";
        await using var cmd = new SqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("@UserId", auth.UserId);
        cmd.Parameters.AddWithValue("@Username", auth.Username);

        var logs = new List<object>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            logs.Add(new
            {
                id = reader.GetInt32(0),
                action = reader.GetString(1),
                details = reader.IsDBNull(2) ? "" : reader.GetString(2),
                ipAddress = reader.IsDBNull(3) ? "" : reader.GetString(3),
                createdAt = ToUtc(reader.GetDateTime(4))
            });
        }
        return Results.Ok(logs);
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not load activity: {ex.Message}");
    }
});

// ========================================================
// USER ACTIVE SESSIONS (GET /api/auth/sessions, DELETE /api/auth/sessions/{id})
// ========================================================
app.MapGet("/api/auth/sessions", async (HttpContext http) =>
{
    var auth = await AuthenticateAsync(http, connectionString);
    if (auth is null)
        return Results.Json(new { message = "Unauthorized. Please log in again." }, statusCode: 401);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT Id, CreatedAt, LastActivityAt, ExpiresAt, IpAddress, UserAgent
            FROM UserSessions
            WHERE UserId = @UserId AND IsRevoked = 0 AND ExpiresAt > SYSUTCDATETIME()
            ORDER BY LastActivityAt DESC;";
        await using var cmd = new SqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("@UserId", auth.UserId);

        var sessions = new List<object>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            var id = reader.GetInt32(0);
            sessions.Add(new
            {
                id,
                isCurrent = id == auth.SessionId,
                createdAt = ToUtc(reader.GetDateTime(1)),
                lastActivityAt = ToUtc(reader.GetDateTime(2)),
                expiresAt = ToUtc(reader.GetDateTime(3)),
                ipAddress = reader.IsDBNull(4) ? "Unknown" : reader.GetString(4),
                userAgent = reader.IsDBNull(5) ? "Browser" : reader.GetString(5)
            });
        }
        return Results.Ok(sessions);
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not load sessions: {ex.Message}");
    }
});

app.MapDelete("/api/auth/sessions/{id:int}", async (HttpContext http, int id) =>
{
    var auth = await AuthenticateAsync(http, connectionString);
    if (auth is null)
        return Results.Json(new { message = "Unauthorized. Please log in again." }, statusCode: 401);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = "UPDATE UserSessions SET IsRevoked = 1 WHERE Id = @Id AND UserId = @UserId;";
        await using var cmd = new SqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("@Id", id);
        cmd.Parameters.AddWithValue("@UserId", auth.UserId);
        var affected = await cmd.ExecuteNonQueryAsync();
        if (affected == 0)
            return Results.NotFound(new { message = "Session not found." });

        await WriteAuditLogAsync(connection, auth.UserId, auth.Username, "SESSION_REVOKED",
            $"User revoked session #{id}.", GetClientIp(http));

        return Results.Ok(new { message = "Session revoked successfully.", revokedCurrent = id == auth.SessionId });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not revoke session: {ex.Message}");
    }
});

// ========================================================
// FORGOT PASSWORD REQUEST (POST /api/auth/forgot-password)
// Standard OWASP behavior: generic response without account enumeration
// ========================================================
app.MapPost("/api/auth/forgot-password", async (HttpContext http, ForgotPasswordRequest request) =>
{
    if (string.IsNullOrWhiteSpace(request.Username))
        return Results.BadRequest(new { message = "Please enter your username or email." });

    var identifier = request.Username.Trim();
    var ip = GetClientIp(http);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        await WriteAuditLogAsync(connection, null, identifier, "PASSWORD_RESET_REQUESTED",
            "Password reset requested from login page.", ip);

        return Results.Ok(new
        {
            message = "If an account matches that username or email, your reset request has been logged for administrator review."
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not process request: {ex.Message}");
    }
});

// ========================================================
// ADMIN: LIST USERS + SUMMARY STATS (GET /api/admin/users)
// Strictly requires valid session + admin role
// ========================================================
app.MapGet("/api/admin/users", async (HttpContext http) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT Id, Username, FullName, Email, Role, IsActive,
                   FailedLoginAttempts, LockoutUntil, LastLoginAt, CreatedAt, UpdatedAt
            FROM Users
            ORDER BY Id DESC;";

        var users = new List<object>();
        await using (var cmd = new SqlCommand(sql, connection))
        await using (var reader = await cmd.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
                var lockout = reader.IsDBNull(7) ? (DateTime?)null : ToUtc(reader.GetDateTime(7));
                users.Add(new
                {
                    id = reader.GetInt32(0),
                    username = reader.GetString(1),
                    fullName = reader.IsDBNull(2) ? null : reader.GetString(2),
                    email = reader.IsDBNull(3) ? null : reader.GetString(3),
                    role = NormalizeRole(reader.GetString(4)),
                    isActive = reader.GetBoolean(5),
                    failedLoginAttempts = reader.GetInt32(6),
                    lockoutUntil = lockout,
                    isLocked = lockout.HasValue && lockout.Value > DateTime.UtcNow,
                    lastLoginAt = reader.IsDBNull(8) ? (DateTime?)null : ToUtc(reader.GetDateTime(8)),
                    createdAt = ToUtc(reader.GetDateTime(9)),
                    updatedAt = reader.IsDBNull(10) ? (DateTime?)null : ToUtc(reader.GetDateTime(10))
                });
            }
        }

        return Results.Ok(users);
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not retrieve users: {ex.Message}");
    }
});

// ========================================================
// ADMIN: CREATE USER OR ADMIN (POST /api/admin/users)
// Saves directly into SQL Server with PBKDF2 SHA-256 hash
// ========================================================
app.MapPost("/api/admin/users", async (HttpContext http, AdminCreateUserRequest request) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    var validationError = ValidateNewUserInput(
        request.Username,
        request.Password,
        request.ConfirmPassword ?? request.Password,
        request.Email);
    if (validationError is not null)
        return Results.BadRequest(new { message = validationError });

    var username = request.Username!.Trim();
    var fullName = CleanOptional(request.FullName, 120);
    var email = CleanOptional(request.Email, 150);
    var role = NormalizeRole(request.Role);
    var isActive = request.IsActive ?? true;
    var ip = GetClientIp(http);

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string checkSql = "SELECT COUNT(1) FROM Users WHERE LOWER(Username) = LOWER(@Username);";
        await using (var checkCmd = new SqlCommand(checkSql, connection))
        {
            checkCmd.Parameters.AddWithValue("@Username", username);
            var exists = Convert.ToInt32(await checkCmd.ExecuteScalarAsync()) > 0;
            if (exists)
                return Results.Conflict(new { message = $"Username '{username}' already exists in SQL Server." });
        }

        var (hashBase64, saltBase64) = HashPassword(request.Password!);

        const string insertSql = @"
            INSERT INTO Users (Username, FullName, Email, PasswordHash, PasswordSalt, Role, IsActive, CreatedAt)
            OUTPUT INSERTED.Id, INSERTED.CreatedAt
            VALUES (@Username, @FullName, @Email, @PasswordHash, @PasswordSalt, @Role, @IsActive, SYSUTCDATETIME());";

        int newId;
        DateTime createdAt;
        await using (var insertCmd = new SqlCommand(insertSql, connection))
        {
            insertCmd.Parameters.AddWithValue("@Username", username);
            insertCmd.Parameters.AddWithValue("@FullName", DbNullable(fullName));
            insertCmd.Parameters.AddWithValue("@Email", DbNullable(email));
            insertCmd.Parameters.AddWithValue("@PasswordHash", hashBase64);
            insertCmd.Parameters.AddWithValue("@PasswordSalt", saltBase64);
            insertCmd.Parameters.AddWithValue("@Role", role);
            insertCmd.Parameters.AddWithValue("@IsActive", isActive);

            await using var reader = await insertCmd.ExecuteReaderAsync();
            await reader.ReadAsync();
            newId = reader.GetInt32(0);
            createdAt = ToUtc(reader.GetDateTime(1));
        }

        await WriteAuditLogAsync(connection, auth.User!.UserId, auth.User.Username, "ADMIN_CREATE_USER",
            $"Created {role} account '{username}' (ID #{newId}).", ip);

        return Results.Created($"/api/admin/users/{newId}", new
        {
            message = $"Saved '{username}' ({role}) to SQL Server successfully!",
            user = new
            {
                id = newId,
                username,
                fullName,
                email,
                role,
                isActive,
                failedLoginAttempts = 0,
                lockoutUntil = (DateTime?)null,
                isLocked = false,
                lastLoginAt = (DateTime?)null,
                createdAt
            }
        });
    }
    catch (SqlException ex) when (ex.Number is 2627 or 2601)
    {
        return Results.Conflict(new { message = "This username is already registered in SQL Server." });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not create user in SQL Server: {ex.Message}");
    }
});

// ========================================================
// ADMIN: UPDATE USER (PUT /api/admin/users/{id})
// ========================================================
app.MapPut("/api/admin/users/{id:int}", async (HttpContext http, int id, AdminUpdateUserRequest request) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    var email = request.Email is null ? null : CleanOptional(request.Email, 150);
    if (!string.IsNullOrEmpty(email) && !IsValidEmail(email))
        return Results.BadRequest(new { message = "Please enter a valid email address." });

    var newRole = NormalizeRole(request.Role);
    var newActive = request.IsActive ?? true;

    if (id == auth.User!.UserId)
    {
        if (newRole != "admin")
            return Results.BadRequest(new { message = "You cannot demote your own administrator account." });
        if (!newActive)
            return Results.BadRequest(new { message = "You cannot disable your own administrator account." });
    }

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        string? targetUsername;
        const string findSql = "SELECT Username FROM Users WHERE Id = @Id;";
        await using (var findCmd = new SqlCommand(findSql, connection))
        {
            findCmd.Parameters.AddWithValue("@Id", id);
            targetUsername = (await findCmd.ExecuteScalarAsync()) as string;
            if (targetUsername is null)
                return Results.NotFound(new { message = "User not found." });
        }

        const string updateSql = @"
            UPDATE Users
            SET FullName = @FullName,
                Email = @Email,
                Role = @Role,
                IsActive = @IsActive,
                UpdatedAt = SYSUTCDATETIME()
            WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(updateSql, connection))
        {
            cmd.Parameters.AddWithValue("@FullName", DbNullable(CleanOptional(request.FullName, 120)));
            cmd.Parameters.AddWithValue("@Email", DbNullable(email));
            cmd.Parameters.AddWithValue("@Role", newRole);
            cmd.Parameters.AddWithValue("@IsActive", newActive);
            cmd.Parameters.AddWithValue("@Id", id);
            await cmd.ExecuteNonQueryAsync();
        }

        // If account was disabled, immediately revoke all active sessions for that user
        if (!newActive)
        {
            const string revokeSql = "UPDATE UserSessions SET IsRevoked = 1 WHERE UserId = @Id AND IsRevoked = 0;";
            await using var revokeCmd = new SqlCommand(revokeSql, connection);
            revokeCmd.Parameters.AddWithValue("@Id", id);
            await revokeCmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.User.UserId, auth.User.Username, "ADMIN_UPDATE_USER",
            $"Updated '{targetUsername}' (Role={newRole}, Active={newActive}).", GetClientIp(http));

        return Results.Ok(new { message = $"Updated '{targetUsername}' in SQL Server." });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not update user: {ex.Message}");
    }
});

// ========================================================
// ADMIN: RESET USER PASSWORD (PATCH /api/admin/users/{id}/reset-password)
// ========================================================
app.MapPatch("/api/admin/users/{id:int}/reset-password", async (HttpContext http, int id, AdminResetPasswordRequest request) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    if (string.IsNullOrEmpty(request.NewPassword) || request.NewPassword.Length < 6)
        return Results.BadRequest(new { message = "New password must be at least 6 characters long." });

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        string? targetUsername;
        const string findSql = "SELECT Username FROM Users WHERE Id = @Id;";
        await using (var findCmd = new SqlCommand(findSql, connection))
        {
            findCmd.Parameters.AddWithValue("@Id", id);
            targetUsername = (await findCmd.ExecuteScalarAsync()) as string;
            if (targetUsername is null)
                return Results.NotFound(new { message = "User not found." });
        }

        var (hash, salt) = HashPassword(request.NewPassword);
        const string sql = @"
            UPDATE Users
            SET PasswordHash = @Hash,
                PasswordSalt = @Salt,
                FailedLoginAttempts = 0,
                LockoutUntil = NULL,
                UpdatedAt = SYSUTCDATETIME()
            WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(sql, connection))
        {
            cmd.Parameters.AddWithValue("@Hash", hash);
            cmd.Parameters.AddWithValue("@Salt", salt);
            cmd.Parameters.AddWithValue("@Id", id);
            await cmd.ExecuteNonQueryAsync();
        }

        // Revoke active sessions of target user (unless admin reset their own current password)
        string revokeSql = id == auth.User!.UserId
            ? "UPDATE UserSessions SET IsRevoked = 1 WHERE UserId = @Id AND Id <> @SessionId AND IsRevoked = 0;"
            : "UPDATE UserSessions SET IsRevoked = 1 WHERE UserId = @Id AND IsRevoked = 0;";
        await using (var revokeCmd = new SqlCommand(revokeSql, connection))
        {
            revokeCmd.Parameters.AddWithValue("@Id", id);
            if (id == auth.User.UserId)
                revokeCmd.Parameters.AddWithValue("@SessionId", auth.User.SessionId);
            await revokeCmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.User.UserId, auth.User.Username, "ADMIN_RESET_PASSWORD",
            $"Reset password and cleared lockout for '{targetUsername}'.", GetClientIp(http));

        return Results.Ok(new { message = $"Password reset successfully for '{targetUsername}'." });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not reset password: {ex.Message}");
    }
});

// ========================================================
// ADMIN: UNLOCK LOCKED USER (PATCH /api/admin/users/{id}/unlock)
// ========================================================
app.MapPatch("/api/admin/users/{id:int}/unlock", async (HttpContext http, int id) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        string? targetUsername;
        const string findSql = "SELECT Username FROM Users WHERE Id = @Id;";
        await using (var findCmd = new SqlCommand(findSql, connection))
        {
            findCmd.Parameters.AddWithValue("@Id", id);
            targetUsername = (await findCmd.ExecuteScalarAsync()) as string;
            if (targetUsername is null)
                return Results.NotFound(new { message = "User not found." });
        }

        const string sql = "UPDATE Users SET FailedLoginAttempts = 0, LockoutUntil = NULL, UpdatedAt = SYSUTCDATETIME() WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(sql, connection))
        {
            cmd.Parameters.AddWithValue("@Id", id);
            await cmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.User!.UserId, auth.User.Username, "ADMIN_UNLOCK_USER",
            $"Unlocked account '{targetUsername}'.", GetClientIp(http));

        return Results.Ok(new { message = $"Account '{targetUsername}' unlocked successfully." });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not unlock user: {ex.Message}");
    }
});

// ========================================================
// ADMIN: DELETE USER (DELETE /api/admin/users/{id})
// ========================================================
app.MapDelete("/api/admin/users/{id:int}", async (HttpContext http, int id) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    if (id == auth.User!.UserId)
        return Results.BadRequest(new { message = "You cannot delete your own administrator account while signed in." });

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        string? targetUsername;
        const string findSql = "SELECT Username FROM Users WHERE Id = @Id;";
        await using (var findCmd = new SqlCommand(findSql, connection))
        {
            findCmd.Parameters.AddWithValue("@Id", id);
            targetUsername = (await findCmd.ExecuteScalarAsync()) as string;
            if (targetUsername is null)
                return Results.NotFound(new { message = "User not found." });
        }

        const string deleteSql = "DELETE FROM Users WHERE Id = @Id;";
        await using (var cmd = new SqlCommand(deleteSql, connection))
        {
            cmd.Parameters.AddWithValue("@Id", id);
            await cmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.User.UserId, auth.User.Username, "ADMIN_DELETE_USER",
            $"Deleted user '{targetUsername}' (ID #{id}).", GetClientIp(http));

        return Results.Ok(new { message = $"Deleted '{targetUsername}' from SQL Server." });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not delete user: {ex.Message}");
    }
});

// ========================================================
// ADMIN: AUDIT LOGS (GET /api/admin/audit-logs)
// ========================================================
app.MapGet("/api/admin/audit-logs", async (HttpContext http) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT TOP 50 Id, UserId, Username, Action, Details, IpAddress, CreatedAt
            FROM AuditLogs
            ORDER BY CreatedAt DESC;";
        await using var cmd = new SqlCommand(sql, connection);

        var logs = new List<object>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            logs.Add(new
            {
                id = reader.GetInt32(0),
                userId = reader.IsDBNull(1) ? (int?)null : reader.GetInt32(1),
                username = reader.IsDBNull(2) ? "system" : reader.GetString(2),
                action = reader.GetString(3),
                details = reader.IsDBNull(4) ? "" : reader.GetString(4),
                ipAddress = reader.IsDBNull(5) ? "" : reader.GetString(5),
                createdAt = ToUtc(reader.GetDateTime(6))
            });
        }
        return Results.Ok(logs);
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not load audit logs: {ex.Message}");
    }
});

// ========================================================
// ADMIN: STATS (GET /api/admin/stats)
// ========================================================
app.MapGet("/api/admin/stats", async (HttpContext http) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT
                @@SERVERNAME,
                DB_NAME(),
                (SELECT COUNT(1) FROM Users),
                (SELECT COUNT(1) FROM Users WHERE LOWER(Role) = 'admin'),
                (SELECT COUNT(1) FROM Users WHERE LOWER(Role) <> 'admin'),
                (SELECT COUNT(1) FROM Users WHERE IsActive = 1),
                (SELECT COUNT(1) FROM Users WHERE LockoutUntil > SYSUTCDATETIME()),
                (SELECT COUNT(1) FROM UserSessions WHERE IsRevoked = 0 AND ExpiresAt > SYSUTCDATETIME()),
                (SELECT COUNT(1) FROM AuditLogs);";

        await using var cmd = new SqlCommand(sql, connection);
        await using var reader = await cmd.ExecuteReaderAsync();
        await reader.ReadAsync();

        return Results.Ok(new
        {
            server = reader.GetString(0),
            database = reader.GetString(1),
            mode = "mssql",
            totalUsers = reader.GetInt32(2),
            adminCount = reader.GetInt32(3),
            memberCount = reader.GetInt32(4),
            activeUsers = reader.GetInt32(5),
            lockedUsers = reader.GetInt32(6),
            activeSessions = reader.GetInt32(7),
            totalAuditLogs = reader.GetInt32(8)
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not load stats: {ex.Message}");
    }
});

// ========================================================
// ADMIN: CLEANUP EXPIRED SESSIONS (POST /api/admin/sessions/cleanup)
// ========================================================
app.MapPost("/api/admin/sessions/cleanup", async (HttpContext http) =>
{
    var auth = await AuthenticateAdminAsync(http, connectionString);
    if (auth.Error is not null) return auth.Error;

    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = "DELETE FROM UserSessions WHERE IsRevoked = 1 OR ExpiresAt <= SYSUTCDATETIME();";
        int purged;
        await using (var cmd = new SqlCommand(sql, connection))
        {
            purged = await cmd.ExecuteNonQueryAsync();
        }

        await WriteAuditLogAsync(connection, auth.User!.UserId, auth.User.Username, "SESSIONS_CLEANED",
            $"Purged {purged} expired/revoked session record(s) from SQL Server.", GetClientIp(http));

        return Results.Ok(new
        {
            message = $"Cleaned up {purged} expired/revoked session(s).",
            purgedCount = purged
        });
    }
    catch (Exception ex)
    {
        return Results.Problem($"Could not clean sessions: {ex.Message}");
    }
});

app.Run();

// ========================================================
// HELPER FUNCTIONS
// ========================================================
static string NormalizeRole(string? role)
    => string.Equals(role?.Trim(), "admin", StringComparison.OrdinalIgnoreCase) ? "admin" : "user";

static string? CleanOptional(string? value, int maxLen)
{
    if (string.IsNullOrWhiteSpace(value)) return null;
    var trimmed = value.Trim();
    return trimmed.Length > maxLen ? trimmed[..maxLen] : trimmed;
}

static object DbNullable(string? value) => string.IsNullOrWhiteSpace(value) ? DBNull.Value : value;

static DateTime ToUtc(DateTime dt) => DateTime.SpecifyKind(dt, DateTimeKind.Utc);

static bool IsValidEmail(string email)
    => Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");

static string? ValidateNewUserInput(string? username, string? password, string? confirmPassword, string? email)
{
    if (string.IsNullOrWhiteSpace(username))
        return "Username or email is required.";
    if (username.Trim().Length < 3)
        return "Username must be at least 3 characters long.";
    if (username.Trim().Length > 100)
        return "Username must be 100 characters or fewer.";
    if (!string.IsNullOrWhiteSpace(email) && !IsValidEmail(email.Trim()))
        return "Please enter a valid email address.";
    if (string.IsNullOrEmpty(password) || password.Length < 6)
        return "Password must be at least 6 characters long.";
    if (password != confirmPassword)
        return "Passwords do not match.";
    return null;
}

static (string HashBase64, string SaltBase64) HashPassword(string password)
{
    var salt = RandomNumberGenerator.GetBytes(SaltSize);
    var hash = Rfc2898DeriveBytes.Pbkdf2(
        Encoding.UTF8.GetBytes(password),
        salt,
        iterations: PasswordIterations,
        hashAlgorithm: HashAlgorithmName.SHA256,
        outputLength: HashSize
    );
    return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
}

static bool VerifyPassword(string password, string storedHashBase64, string storedSaltBase64)
{
    var salt = Convert.FromBase64String(storedSaltBase64);
    var expectedHash = Convert.FromBase64String(storedHashBase64);
    var computedHash = Rfc2898DeriveBytes.Pbkdf2(
        Encoding.UTF8.GetBytes(password),
        salt,
        iterations: PasswordIterations,
        hashAlgorithm: HashAlgorithmName.SHA256,
        outputLength: HashSize
    );
    return CryptographicOperations.FixedTimeEquals(computedHash, expectedHash);
}

static string GenerateSecureToken()
{
    var bytes = RandomNumberGenerator.GetBytes(32);
    return Convert.ToBase64String(bytes)
        .Replace('+', '-')
        .Replace('/', '_')
        .TrimEnd('=');
}

static string HashToken(string rawToken)
{
    var digest = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
    return Convert.ToHexString(digest).ToLowerInvariant();
}

static string? ExtractBearerToken(HttpContext http)
{
    var header = http.Request.Headers.Authorization.ToString();
    if (string.IsNullOrWhiteSpace(header)) return null;
    if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return null;
    var token = header["Bearer ".Length..].Trim();
    return string.IsNullOrEmpty(token) ? null : token;
}

static string GetClientIp(HttpContext http)
{
    var forwarded = http.Request.Headers["X-Forwarded-For"].FirstOrDefault();
    if (!string.IsNullOrWhiteSpace(forwarded))
        return forwarded.Split(',')[0].Trim();
    return http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
}

static async Task<AuthContext?> AuthenticateAsync(HttpContext http, string connectionString, bool touchSession = false)
{
    var rawToken = ExtractBearerToken(http);
    if (string.IsNullOrEmpty(rawToken)) return null;

    var tokenHash = HashToken(rawToken);
    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string sql = @"
            SELECT s.Id, s.CreatedAt, s.ExpiresAt,
                   u.Id, u.Username, u.FullName, u.Email, u.Role,
                   u.IsActive, u.TwoFactorEnabled, u.LoginAlertsEnabled,
                   u.LastLoginAt, u.CreatedAt
            FROM UserSessions s
            JOIN Users u ON u.Id = s.UserId
            WHERE s.TokenHash = @TokenHash
              AND s.IsRevoked = 0
              AND s.ExpiresAt > SYSUTCDATETIME()
              AND u.IsActive = 1;";

        AuthContext? auth = null;
        await using (var cmd = new SqlCommand(sql, connection))
        {
            cmd.Parameters.AddWithValue("@TokenHash", tokenHash);
            await using var reader = await cmd.ExecuteReaderAsync();
            if (await reader.ReadAsync())
            {
                auth = new AuthContext(
                    SessionId: reader.GetInt32(0),
                    SessionCreatedAt: ToUtc(reader.GetDateTime(1)),
                    SessionExpiresAt: ToUtc(reader.GetDateTime(2)),
                    UserId: reader.GetInt32(3),
                    Username: reader.GetString(4),
                    FullName: reader.IsDBNull(5) ? null : reader.GetString(5),
                    Email: reader.IsDBNull(6) ? null : reader.GetString(6),
                    Role: NormalizeRole(reader.GetString(7)),
                    IsActive: reader.GetBoolean(8),
                    TwoFactorEnabled: reader.GetBoolean(9),
                    LoginAlertsEnabled: reader.GetBoolean(10),
                    LastLoginAt: reader.IsDBNull(11) ? null : ToUtc(reader.GetDateTime(11)),
                    CreatedAt: ToUtc(reader.GetDateTime(12))
                );
            }
        }

        if (auth is not null && touchSession)
        {
            const string touchSql = "UPDATE UserSessions SET LastActivityAt = SYSUTCDATETIME() WHERE Id = @SessionId;";
            await using var touchCmd = new SqlCommand(touchSql, connection);
            touchCmd.Parameters.AddWithValue("@SessionId", auth.SessionId);
            await touchCmd.ExecuteNonQueryAsync();
        }

        return auth;
    }
    catch
    {
        return null;
    }
}

static async Task<(AuthContext? User, IResult? Error)> AuthenticateAdminAsync(HttpContext http, string connectionString)
{
    var auth = await AuthenticateAsync(http, connectionString);
    if (auth is null)
        return (null, Results.Json(new { message = "Authentication required. Please log in." }, statusCode: 401));
    if (auth.Role != "admin")
        return (null, Results.Json(new { message = "Forbidden. Administrator access required." }, statusCode: 403));
    return (auth, null);
}

static async Task WriteAuditLogAsync(
    SqlConnection connection,
    int? userId,
    string? username,
    string action,
    string? details,
    string? ipAddress)
{
    try
    {
        const string sql = @"
            INSERT INTO AuditLogs (UserId, Username, Action, Details, IpAddress, CreatedAt)
            VALUES (@UserId, @Username, @Action, @Details, @IpAddress, SYSUTCDATETIME());";
        await using var cmd = new SqlCommand(sql, connection);
        cmd.Parameters.AddWithValue("@UserId", userId.HasValue ? userId.Value : DBNull.Value);
        cmd.Parameters.AddWithValue("@Username", DbNullable(CleanOptional(username, 100)));
        cmd.Parameters.AddWithValue("@Action", CleanOptional(action, 80) ?? "EVENT");
        cmd.Parameters.AddWithValue("@Details", DbNullable(CleanOptional(details, 400)));
        cmd.Parameters.AddWithValue("@IpAddress", DbNullable(CleanOptional(ipAddress, 64)));
        await cmd.ExecuteNonQueryAsync();
    }
    catch
    {
        // Audit log failures should never crash primary auth flow
    }
}

static async Task EnsureDatabaseSchemaAsync(string connectionString, ILogger logger)
{
    try
    {
        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync();

        const string schemaSql = @"
            IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Users')
            BEGIN
                CREATE TABLE Users (
                    Id INT IDENTITY(1,1) PRIMARY KEY,
                    Username NVARCHAR(100) NOT NULL UNIQUE,
                    FullName NVARCHAR(120) NULL,
                    Email NVARCHAR(150) NULL,
                    PasswordHash NVARCHAR(256) NOT NULL,
                    PasswordSalt NVARCHAR(256) NOT NULL,
                    Role NVARCHAR(20) NOT NULL DEFAULT 'user',
                    IsActive BIT NOT NULL DEFAULT 1,
                    FailedLoginAttempts INT NOT NULL DEFAULT 0,
                    LockoutUntil DATETIME2 NULL,
                    LastLoginAt DATETIME2 NULL,
                    TwoFactorEnabled BIT NOT NULL DEFAULT 0,
                    LoginAlertsEnabled BIT NOT NULL DEFAULT 1,
                    CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
                    UpdatedAt DATETIME2 NULL
                );
            END
            ELSE
            BEGIN
                IF COL_LENGTH('Users', 'FullName') IS NULL
                    ALTER TABLE Users ADD FullName NVARCHAR(120) NULL;
                IF COL_LENGTH('Users', 'Email') IS NULL
                    ALTER TABLE Users ADD Email NVARCHAR(150) NULL;
                IF COL_LENGTH('Users', 'IsActive') IS NULL
                    ALTER TABLE Users ADD IsActive BIT NOT NULL CONSTRAINT DF_Users_IsActive DEFAULT 1;
                IF COL_LENGTH('Users', 'FailedLoginAttempts') IS NULL
                    ALTER TABLE Users ADD FailedLoginAttempts INT NOT NULL CONSTRAINT DF_Users_FailedLoginAttempts DEFAULT 0;
                IF COL_LENGTH('Users', 'LockoutUntil') IS NULL
                    ALTER TABLE Users ADD LockoutUntil DATETIME2 NULL;
                IF COL_LENGTH('Users', 'LastLoginAt') IS NULL
                    ALTER TABLE Users ADD LastLoginAt DATETIME2 NULL;
                IF COL_LENGTH('Users', 'TwoFactorEnabled') IS NULL
                    ALTER TABLE Users ADD TwoFactorEnabled BIT NOT NULL CONSTRAINT DF_Users_TwoFactorEnabled DEFAULT 0;
                IF COL_LENGTH('Users', 'LoginAlertsEnabled') IS NULL
                    ALTER TABLE Users ADD LoginAlertsEnabled BIT NOT NULL CONSTRAINT DF_Users_LoginAlertsEnabled DEFAULT 1;
                IF COL_LENGTH('Users', 'UpdatedAt') IS NULL
                    ALTER TABLE Users ADD UpdatedAt DATETIME2 NULL;
            END

            IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'UserSessions')
            BEGIN
                CREATE TABLE UserSessions (
                    Id INT IDENTITY(1,1) PRIMARY KEY,
                    UserId INT NOT NULL CONSTRAINT FK_UserSessions_Users FOREIGN KEY REFERENCES Users(Id) ON DELETE CASCADE,
                    TokenHash NVARCHAR(128) NOT NULL UNIQUE,
                    CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
                    LastActivityAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
                    ExpiresAt DATETIME2 NOT NULL,
                    IpAddress NVARCHAR(64) NULL,
                    UserAgent NVARCHAR(255) NULL,
                    IsRevoked BIT NOT NULL DEFAULT 0
                );
            END

            IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'AuditLogs')
            BEGIN
                CREATE TABLE AuditLogs (
                    Id INT IDENTITY(1,1) PRIMARY KEY,
                    UserId INT NULL,
                    Username NVARCHAR(100) NULL,
                    Action NVARCHAR(80) NOT NULL,
                    Details NVARCHAR(400) NULL,
                    IpAddress NVARCHAR(64) NULL,
                    CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
                );
            END";

        await using (var cmd = new SqlCommand(schemaSql, connection))
        {
            await cmd.ExecuteNonQueryAsync();
        }

        // Seed a default admin ONLY if Users table is completely empty
        const string countSql = "SELECT COUNT(1) FROM Users;";
        int userCount;
        await using (var countCmd = new SqlCommand(countSql, connection))
        {
            userCount = Convert.ToInt32(await countCmd.ExecuteScalarAsync());
        }

        if (userCount == 0)
        {
            var (hash, salt) = HashPassword("Admin@123");
            const string seedSql = @"
                INSERT INTO Users (Username, FullName, Email, PasswordHash, PasswordSalt, Role, IsActive, CreatedAt)
                VALUES ('admin', 'System Administrator', 'admin@hellobuddy.local', @Hash, @Salt, 'admin', 1, SYSUTCDATETIME());";
            await using var seedCmd = new SqlCommand(seedSql, connection);
            seedCmd.Parameters.AddWithValue("@Hash", hash);
            seedCmd.Parameters.AddWithValue("@Salt", salt);
            await seedCmd.ExecuteNonQueryAsync();
            await WriteAuditLogAsync(connection, null, "system", "SEED_ADMIN",
                "Initial administrator account 'admin' created automatically.", "127.0.0.1");
            logger.LogInformation("Seeded initial administrator account: username 'admin' / password 'Admin@123'. Please change it after first login.");
        }

        logger.LogInformation("SQL Server schema verified successfully.");
    }
    catch (Exception ex)
    {
        logger.LogWarning("Could not initialize SQL Server schema on startup: {Message}", ex.Message);
    }
}

// ========================================================
// REQUEST / INTERNAL DTOs
// ========================================================
public record RegisterRequest(string? Username, string? Password, string? ConfirmPassword, string? Role, string? FullName = null, string? Email = null);
public record LoginRequest(string? Username, string? Password, bool RememberMe);
public record LogoutRequest(string? Reason = null);
public record ChangePasswordRequest(string? CurrentPassword, string? NewPassword, string? ConfirmPassword);
public record UpdatePreferencesRequest(string? FullName, string? Email, bool? LoginAlertsEnabled, bool? TwoFactorEnabled);
public record ForgotPasswordRequest(string? Username);
public record AdminCreateUserRequest(string? Username, string? Password, string? ConfirmPassword, string? Role, string? FullName = null, string? Email = null, bool? IsActive = true);
public record AdminUpdateUserRequest(string? FullName, string? Email, string? Role, bool? IsActive);
public record AdminResetPasswordRequest(string? NewPassword);
public record AuthContext(
    int SessionId,
    DateTime SessionCreatedAt,
    DateTime SessionExpiresAt,
    int UserId,
    string Username,
    string? FullName,
    string? Email,
    string Role,
    bool IsActive,
    bool TwoFactorEnabled,
    bool LoginAlertsEnabled,
    DateTime? LastLoginAt,
    DateTime CreatedAt
);
