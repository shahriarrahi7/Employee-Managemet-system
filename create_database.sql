-- =========================================================================
-- Hello Buddy — SQL Server Database & Schema Setup Script
-- Database: UserAuthDB
-- Safe to run multiple times (idempotent creation + column migrations)
-- =========================================================================

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'UserAuthDB')
BEGIN
    CREATE DATABASE UserAuthDB;
    PRINT 'Database UserAuthDB created successfully.';
END
ELSE
BEGIN
    PRINT 'Database UserAuthDB already exists.';
END
GO

USE UserAuthDB;
GO

-- 1. Users Table
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'Users')
BEGIN
    CREATE TABLE Users (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Username NVARCHAR(100) NOT NULL UNIQUE,
        FullName NVARCHAR(120) NULL,
        Email NVARCHAR(150) NULL,
        PasswordHash NVARCHAR(256) NOT NULL,
        PasswordSalt NVARCHAR(256) NOT NULL,
        Role NVARCHAR(20) NOT NULL DEFAULT 'user'
            CONSTRAINT CK_Users_Role CHECK (Role IN ('admin', 'user')),
        IsActive BIT NOT NULL DEFAULT 1,
        FailedLoginAttempts INT NOT NULL DEFAULT 0,
        LockoutUntil DATETIME2 NULL,
        LastLoginAt DATETIME2 NULL,
        TwoFactorEnabled BIT NOT NULL DEFAULT 0,
        LoginAlertsEnabled BIT NOT NULL DEFAULT 1,
        CreatedAt DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedAt DATETIME2 NULL
    );
    PRINT 'Table Users created successfully.';
END
ELSE
BEGIN
    PRINT 'Table Users already exists. Applying column migrations if needed...';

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
GO

-- 2. UserSessions Table (Server-side session token tracking & revocation)
IF NOT EXISTS (SELECT * FROM sys.tables WHERE name = N'UserSessions')
BEGIN
    CREATE TABLE UserSessions (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        UserId INT NOT NULL
            CONSTRAINT FK_UserSessions_Users FOREIGN KEY REFERENCES Users(Id) ON DELETE CASCADE,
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
    PRINT 'Table UserSessions created successfully.';
END
ELSE
BEGIN
    PRINT 'Table UserSessions already exists.';
END
GO

-- 3. AuditLogs Table (Persisted security & admin event log)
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
    CREATE INDEX IX_AuditLogs_CreatedAt ON AuditLogs(CreatedAt DESC);
    CREATE INDEX IX_AuditLogs_Username ON AuditLogs(Username);
    PRINT 'Table AuditLogs created successfully.';
END
ELSE
BEGIN
    PRINT 'Table AuditLogs already exists.';
END
GO
