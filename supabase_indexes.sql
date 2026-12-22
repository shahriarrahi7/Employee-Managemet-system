-- =========================================================================
-- Hello Buddy EMS — PostgreSQL / Supabase Performance Indexes
-- Run this idempotent script in Supabase SQL Editor to speed up queries.
-- =========================================================================

-- Session lookup on every authenticated API request
CREATE INDEX IF NOT EXISTS idx_user_sessions_token_active
    ON "UserSessions" ("TokenHash", "IsRevoked", "ExpiresAt");

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active
    ON "UserSessions" ("UserId", "IsRevoked", "ExpiresAt");

-- Users & RBAC lookups
CREATE INDEX IF NOT EXISTS idx_users_active
    ON "Users" ("IsActive", "CreatedAt" DESC);

CREATE INDEX IF NOT EXISTS idx_user_roles_role_id
    ON "UserRoles" ("RoleId");

CREATE INDEX IF NOT EXISTS idx_role_permissions_perm_id
    ON "RolePermissions" ("PermissionId");

-- Employees & Departments
CREATE INDEX IF NOT EXISTS idx_employees_dept_active
    ON "Employees" ("DepartmentId", "IsActive");

CREATE INDEX IF NOT EXISTS idx_employees_user_id
    ON "Employees" ("UserId");

-- Attendance (daily check-in/out & monthly reports)
CREATE INDEX IF NOT EXISTS idx_attendance_emp_date
    ON "Attendance" ("EmployeeId", "WorkDate" DESC);

CREATE INDEX IF NOT EXISTS idx_attendance_date_status
    ON "Attendance" ("WorkDate", "Status");

CREATE INDEX IF NOT EXISTS idx_attendance_corrections_emp
    ON "AttendanceCorrections" ("EmployeeId", "CreatedAt" DESC);

CREATE INDEX IF NOT EXISTS idx_attendance_corrections_status
    ON "AttendanceCorrections" ("Status", "CreatedAt" DESC);

-- Leaves
CREATE INDEX IF NOT EXISTS idx_leave_balances_emp_year
    ON "LeaveBalances" ("EmployeeId", "Year");

CREATE INDEX IF NOT EXISTS idx_leave_requests_emp_dates
    ON "LeaveRequests" ("EmployeeId", "StartDate", "EndDate");

CREATE INDEX IF NOT EXISTS idx_leave_requests_status_created
    ON "LeaveRequests" ("Status", "CreatedAt" DESC);

-- Audit logs
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_created
    ON "AuditLogs" ("UserId", "CreatedAt" DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON "AuditLogs" ("CreatedAt" DESC);
