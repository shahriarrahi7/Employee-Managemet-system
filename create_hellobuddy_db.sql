-- =========================================================================
-- Hello Buddy — Employee & Access Management System
-- Database: HelloBuddyDB (Microsoft SQL Server)
-- 16 Normalized Relational Tables with PKs, FKs, Constraints, and Indexes
-- Safe & Idempotent: Never drops existing tables or overwrites user data.
-- =========================================================================

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'HelloBuddyDB')
BEGIN
    CREATE DATABASE HelloBuddyDB;
    PRINT 'Database HelloBuddyDB created successfully.';
END
ELSE
BEGIN
    PRINT 'Database HelloBuddyDB already exists.';
END
GO

USE HelloBuddyDB;
GO

-- 1. Roles
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Roles')
BEGIN
    CREATE TABLE Roles (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Name NVARCHAR(60) NOT NULL UNIQUE,
        Description NVARCHAR(250) NULL,
        IsSystem BIT NOT NULL DEFAULT 0,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
END
GO

-- 2. Permissions
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Permissions')
BEGIN
    CREATE TABLE Permissions (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Name NVARCHAR(80) NOT NULL UNIQUE,
        Category NVARCHAR(50) NOT NULL DEFAULT 'General',
        Description NVARCHAR(250) NULL
    );
END
GO

-- 3. RolePermissions (M:N)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'RolePermissions')
BEGIN
    CREATE TABLE RolePermissions (
        RoleId INT NOT NULL CONSTRAINT FK_RolePermissions_Roles FOREIGN KEY REFERENCES Roles(Id) ON DELETE CASCADE,
        PermissionId INT NOT NULL CONSTRAINT FK_RolePermissions_Permissions FOREIGN KEY REFERENCES Permissions(Id) ON DELETE CASCADE,
        CONSTRAINT PK_RolePermissions PRIMARY KEY (RoleId, PermissionId)
    );
END
GO

-- 4. Users
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Users')
BEGIN
    CREATE TABLE Users (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Username NVARCHAR(100) NOT NULL UNIQUE,
        FullName NVARCHAR(120) NULL,
        Email NVARCHAR(150) NULL,
        PasswordHash NVARCHAR(256) NOT NULL,
        PasswordSalt NVARCHAR(256) NOT NULL,
        LegacyRole NVARCHAR(50) NOT NULL DEFAULT 'Employee',
        IsActive BIT NOT NULL DEFAULT 1,
        FailedLoginAttempts INT NOT NULL DEFAULT 0,
        LockoutUntil DATETIME2 NULL,
        LastLoginAt DATETIME2 NULL,
        PasswordResetTokenHash NVARCHAR(128) NULL,
        PasswordResetExpiresAt DATETIME2 NULL,
        TwoFactorEnabled BIT NOT NULL DEFAULT 0,
        LoginAlertsEnabled BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
    CREATE UNIQUE INDEX IX_Users_Email ON Users(Email) WHERE Email IS NOT NULL;
END
GO

-- 5. UserRoles (M:N)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'UserRoles')
BEGIN
    CREATE TABLE UserRoles (
        UserId INT NOT NULL CONSTRAINT FK_UserRoles_Users FOREIGN KEY REFERENCES Users(Id) ON DELETE CASCADE,
        RoleId INT NOT NULL CONSTRAINT FK_UserRoles_Roles FOREIGN KEY REFERENCES Roles(Id) ON DELETE CASCADE,
        AssignedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_UserRoles PRIMARY KEY (UserId, RoleId)
    );
END
GO

-- 6. Departments
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Departments')
BEGIN
    CREATE TABLE Departments (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Name NVARCHAR(100) NOT NULL UNIQUE,
        Code NVARCHAR(20) NOT NULL UNIQUE,
        Description NVARCHAR(300) NULL,
        ManagerUserId INT NULL CONSTRAINT FK_Departments_Manager FOREIGN KEY REFERENCES Users(Id) ON DELETE SET NULL,
        IsActive BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
END
GO

-- 7. Designations
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Designations')
BEGIN
    CREATE TABLE Designations (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Title NVARCHAR(100) NOT NULL UNIQUE,
        DepartmentId INT NULL CONSTRAINT FK_Designations_Departments FOREIGN KEY REFERENCES Departments(Id) ON DELETE SET NULL,
        Level NVARCHAR(40) NULL,
        IsActive BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
END
GO

-- 8. Employees
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Employees')
BEGIN
    CREATE TABLE Employees (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        EmployeeCode NVARCHAR(30) NOT NULL UNIQUE,
        FullName NVARCHAR(120) NOT NULL,
        Email NVARCHAR(150) NOT NULL UNIQUE,
        Phone NVARCHAR(30) NULL,
        Address NVARCHAR(300) NULL,
        DepartmentId INT NOT NULL CONSTRAINT FK_Employees_Departments FOREIGN KEY REFERENCES Departments(Id),
        DesignationId INT NULL CONSTRAINT FK_Employees_Designations FOREIGN KEY REFERENCES Designations(Id) ON DELETE SET NULL,
        UserId INT NULL CONSTRAINT FK_Employees_Users FOREIGN KEY REFERENCES Users(Id) ON DELETE SET NULL,
        JoiningDate DATE NOT NULL,
        EmploymentStatus NVARCHAR(20) NOT NULL DEFAULT 'Active'
            CONSTRAINT CK_Employees_Status CHECK (EmploymentStatus IN ('Active', 'Inactive', 'OnLeave', 'Terminated')),
        IsActive BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
    CREATE UNIQUE INDEX IX_Employees_UserId ON Employees(UserId) WHERE UserId IS NOT NULL;
    CREATE INDEX IX_Employees_DepartmentId ON Employees(DepartmentId);
END
GO

-- 9. UserSessions (SHA-256 hashed tokens only — never plaintext)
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
    CREATE INDEX IX_UserSessions_UserId ON UserSessions(UserId);
    CREATE INDEX IX_UserSessions_ExpiresAt ON UserSessions(ExpiresAt);
END
GO

-- 10. AuditLogs (immutable security & business trail)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'AuditLogs')
BEGIN
    CREATE TABLE AuditLogs (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        UserId INT NULL,
        Username NVARCHAR(100) NULL,
        Action NVARCHAR(80) NOT NULL,
        EntityType NVARCHAR(60) NULL,
        EntityId NVARCHAR(60) NULL,
        Details NVARCHAR(600) NULL,
        IpAddress NVARCHAR(64) NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
    CREATE INDEX IX_AuditLogs_CreatedAt ON AuditLogs(CreatedAt DESC);
    CREATE INDEX IX_AuditLogs_UserId ON AuditLogs(UserId);
    CREATE INDEX IX_AuditLogs_Action ON AuditLogs(Action);
END
GO

-- 11. Attendance (one record per employee per working day)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Attendance')
BEGIN
    CREATE TABLE Attendance (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        EmployeeId INT NOT NULL CONSTRAINT FK_Attendance_Employees FOREIGN KEY REFERENCES Employees(Id),
        WorkDate DATE NOT NULL,
        CheckInTime DATETIME2 NULL,
        CheckOutTime DATETIME2 NULL,
        WorkMinutes INT NULL,
        Status NVARCHAR(20) NOT NULL DEFAULT 'Present'
            CONSTRAINT CK_Attendance_Status CHECK (Status IN ('Present', 'Absent', 'Late', 'HalfDay', 'OnLeave')),
        Notes NVARCHAR(300) NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL,
        CONSTRAINT UQ_Attendance_Employee_Date UNIQUE (EmployeeId, WorkDate),
        CONSTRAINT CK_Attendance_CheckOut CHECK (CheckOutTime IS NULL OR (CheckInTime IS NOT NULL AND CheckOutTime >= CheckInTime))
    );
    CREATE INDEX IX_Attendance_WorkDate ON Attendance(WorkDate);
    CREATE INDEX IX_Attendance_Status ON Attendance(Status);
END
GO

-- 12. AttendanceCorrections
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'AttendanceCorrections')
BEGIN
    CREATE TABLE AttendanceCorrections (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        AttendanceId INT NOT NULL CONSTRAINT FK_Corrections_Attendance FOREIGN KEY REFERENCES Attendance(Id) ON DELETE CASCADE,
        EmployeeId INT NOT NULL CONSTRAINT FK_Corrections_Employees FOREIGN KEY REFERENCES Employees(Id),
        RequestedCheckIn DATETIME2 NULL,
        RequestedCheckOut DATETIME2 NULL,
        RequestedStatus NVARCHAR(20) NULL,
        Reason NVARCHAR(400) NOT NULL,
        Status NVARCHAR(20) NOT NULL DEFAULT 'Pending'
            CONSTRAINT CK_Corrections_Status CHECK (Status IN ('Pending', 'Approved', 'Rejected')),
        ReviewedByUserId INT NULL CONSTRAINT FK_Corrections_Reviewer FOREIGN KEY REFERENCES Users(Id) ON DELETE SET NULL,
        ReviewComment NVARCHAR(300) NULL,
        ReviewedAt DATETIME2 NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
    CREATE INDEX IX_Corrections_Status ON AttendanceCorrections(Status);
END
GO

-- 13. LeaveTypes
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'LeaveTypes')
BEGIN
    CREATE TABLE LeaveTypes (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Name NVARCHAR(60) NOT NULL UNIQUE,
        Code NVARCHAR(20) NOT NULL UNIQUE,
        DefaultDaysPerYear INT NOT NULL DEFAULT 10 CHECK (DefaultDaysPerYear >= 0),
        IsPaid BIT NOT NULL DEFAULT 1,
        Description NVARCHAR(250) NULL,
        IsActive BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
END
GO

-- 14. LeaveBalances (per employee, leave type, calendar year)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'LeaveBalances')
BEGIN
    CREATE TABLE LeaveBalances (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        EmployeeId INT NOT NULL CONSTRAINT FK_LeaveBalances_Employees FOREIGN KEY REFERENCES Employees(Id),
        LeaveTypeId INT NOT NULL CONSTRAINT FK_LeaveBalances_LeaveTypes FOREIGN KEY REFERENCES LeaveTypes(Id),
        Year INT NOT NULL CHECK (Year BETWEEN 2000 AND 2100),
        AllocatedDays DECIMAL(5,1) NOT NULL DEFAULT 0 CHECK (AllocatedDays >= 0),
        UsedDays DECIMAL(5,1) NOT NULL DEFAULT 0 CHECK (UsedDays >= 0),
        UpdatedAt DATETIME2 NULL,
        CONSTRAINT UQ_LeaveBalances_Emp_Type_Year UNIQUE (EmployeeId, LeaveTypeId, Year)
    );
END
GO

-- 15. LeaveRequests
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'LeaveRequests')
BEGIN
    CREATE TABLE LeaveRequests (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        EmployeeId INT NOT NULL CONSTRAINT FK_LeaveRequests_Employees FOREIGN KEY REFERENCES Employees(Id),
        LeaveTypeId INT NOT NULL CONSTRAINT FK_LeaveRequests_LeaveTypes FOREIGN KEY REFERENCES LeaveTypes(Id),
        StartDate DATE NOT NULL,
        EndDate DATE NOT NULL,
        TotalDays DECIMAL(5,1) NOT NULL CHECK (TotalDays > 0),
        Reason NVARCHAR(500) NOT NULL,
        Status NVARCHAR(20) NOT NULL DEFAULT 'Pending'
            CONSTRAINT CK_LeaveRequests_Status CHECK (Status IN ('Pending', 'Approved', 'Rejected', 'Cancelled')),
        ApprovedByUserId INT NULL CONSTRAINT FK_LeaveRequests_Approver FOREIGN KEY REFERENCES Users(Id) ON DELETE SET NULL,
        DecisionComment NVARCHAR(300) NULL,
        DecisionAt DATETIME2 NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL,
        CONSTRAINT CK_LeaveRequests_Dates CHECK (EndDate >= StartDate)
    );
    CREATE INDEX IX_LeaveRequests_Employee_Dates ON LeaveRequests(EmployeeId, StartDate, EndDate);
    CREATE INDEX IX_LeaveRequests_Status ON LeaveRequests(Status);
END
GO

-- 16. EmployeeDocuments
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'EmployeeDocuments')
BEGIN
    CREATE TABLE EmployeeDocuments (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        EmployeeId INT NOT NULL CONSTRAINT FK_EmployeeDocs_Employees FOREIGN KEY REFERENCES Employees(Id) ON DELETE CASCADE,
        DocumentType NVARCHAR(50) NOT NULL,
        Title NVARCHAR(150) NOT NULL,
        FileName NVARCHAR(255) NOT NULL,
        StoragePath NVARCHAR(400) NULL,
        ContentType NVARCHAR(100) NULL,
        FileSizeBytes BIGINT NULL,
        UploadedByUserId INT NULL CONSTRAINT FK_EmployeeDocs_Users FOREIGN KEY REFERENCES Users(Id) ON DELETE SET NULL,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
    );
    CREATE INDEX IX_EmployeeDocs_EmployeeId ON EmployeeDocuments(EmployeeId);
END
GO

-- 17. Performance & Query-Optimization Indexes (idempotent)
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_UserSessions_TokenHash_Active' AND object_id = OBJECT_ID(N'UserSessions'))
    CREATE INDEX IX_UserSessions_TokenHash_Active ON UserSessions(TokenHash, IsRevoked, ExpiresAt);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_UserSessions_UserId_Active' AND object_id = OBJECT_ID(N'UserSessions'))
    CREATE INDEX IX_UserSessions_UserId_Active ON UserSessions(UserId, IsRevoked, ExpiresAt);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Attendance_WorkDate_Status' AND object_id = OBJECT_ID(N'Attendance'))
    CREATE INDEX IX_Attendance_WorkDate_Status ON Attendance(WorkDate, Status);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Corrections_EmployeeId' AND object_id = OBJECT_ID(N'AttendanceCorrections'))
    CREATE INDEX IX_Corrections_EmployeeId ON AttendanceCorrections(EmployeeId, CreatedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LeaveRequests_Status_CreatedAt' AND object_id = OBJECT_ID(N'LeaveRequests'))
    CREATE INDEX IX_LeaveRequests_Status_CreatedAt ON LeaveRequests(Status, CreatedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AuditLogs_UserId_CreatedAt' AND object_id = OBJECT_ID(N'AuditLogs'))
    CREATE INDEX IX_AuditLogs_UserId_CreatedAt ON AuditLogs(UserId, CreatedAt DESC);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Employees_IsActive_Status' AND object_id = OBJECT_ID(N'Employees'))
    CREATE INDEX IX_Employees_IsActive_Status ON Employees(IsActive, EmploymentStatus);
GO
