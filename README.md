# Hello Buddy — Employee & Access Management System (EMS v2)

<img width="1854" height="871" alt="Hello Buddy Screenshot" src="https://github.com/user-attachments/assets/9bb7abef-50e9-4e16-89ff-a4e5193c79f2" />

A full-stack **Role-Based Authentication & Employee Management System (EMS)** featuring a 3D flip Login/Registration portal (`index.html`), Admin Console (`admin.html`), HR & Department Manager Portal (`hr.html`), and Employee Portal (`user.html`).

Built with **ASP.NET Core 10 + Entity Framework Core + Microsoft SQL Server (`HelloBuddyDB`)** for full persistent local/server deployment, plus **Vercel Serverless Functions (`api/`)** supporting the complete EMS feature set for live cloud demos.

---

## Core Modules

- **Authentication & Security Portal (`index.html`)**
  - 3D flip Login & Registration card with live password strength meter and confirm-password validation.
  - Account type selector at registration: **User / Employee** or **Admin** (`Super Admin`).
  - Optional `ADMIN_REGISTRATION_CODE` / `Security:AdminRegistrationCode` environment/config gate to restrict public Admin sign-ups in production.
  - Live database/API connectivity status indicator.
  - Forgot Password request workflow (`POST /api/auth/forgot-password`).
- **Admin Console (`admin.html`)**
  - Organization KPI dashboard (Employees, Departments, Attendance Today, Pending Approvals, Active Sessions, DB Engine) with department breakdown chart and live Audit Trail.
  - Full Employee Directory CRUD (search, filters, pagination, activate/deactivate, optional linked login account creation).
  - Departments & Designations management.
  - Attendance Records & Correction Reviews.
  - Leave Approvals & History.
  - Reports & Exports (**Employees**, **Attendance**, **Leaves**) with formula-safe CSV download and Print/PDF view.
  - User Account Management (Add, Role Assignment, Reset Password, Unlock, Enable/Disable, Purge Expired Sessions).
  - Dynamic Roles & Permissions matrix (create custom roles, toggle granular permissions).
  - Immutable Security Audit Logs.
- **HR & Department Manager Portal (`hr.html`)**
  - Scoped HR/Manager dashboard (organization-wide for HR Manager, department-scoped for Department Manager).
  - Employees, Departments, Attendance Records & Corrections, Leave Approvals, and Reports & CSV exports.
- **Employee Self-Service Portal (`user.html`)**
  - Daily Check-In / Check-Out with live clock, work duration calculation, and attendance history.
  - Attendance Correction Requests.
  - Leave Balances, Apply for Leave, Cancel Pending Requests.
  - Personal Profile & Security (edit profile/preferences, Change Password, view & revoke Active Sessions, personal Activity Log).

## Security Highlights

- **PBKDF2 SHA-256** password hashing (100,000 iterations, random 16-byte salt, constant-time verification).
- **Hashed session tokens (SHA-256)** in SQL Server (`UserSessions`) + HMAC-SHA256 signed tokens for stateless cross-container consistency on Vercel.
- **Back/Forward navigation revocation** and **15-minute inactivity auto-logout** with 60-second countdown modal.
- **Account lockout** after 5 consecutive failed attempts (15-minute lockout).
- **Rate limiting** on authentication endpoints (ASP.NET Core).
- **RBAC permission checks** enforced server-side on every endpoint (`401` / `403`).
- **Security headers** (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`).
- **Static file blocking** for `/backend`, `.sql`, `.bat`, `.bak`, `.csproj`, `.cs`, and config files.

---

## Local Setup (ASP.NET Core + SQL Server)

1. Ensure **SQL Server** is running locally. Default connection string in `backend/appsettings.json`:
   ```json
   "DefaultConnection": "Server=localhost;Database=HelloBuddyDB;Trusted_Connection=True;TrustServerCertificate=True;"
   ```
2. Run [start-backend.bat](start-backend.bat) (or `dotnet run --project backend`).
   - Startup automatically runs `create_hellobuddy_db.sql` idempotently, safely copies any legacy users from `UserAuthDB` (read-only), and seeds roles, permissions, departments, designations, leave types, and development accounts.
3. Open **http://localhost:5000** in your browser.

### Development Accounts

| Username | Password | Role | Dashboard |
| :--- | :--- | :--- | :--- |
| `superadmin` | `Admin@123` | Super Admin | `admin.html` |
| `hrmanager` | `HrPass@123` | HR Manager | `hr.html` |
| `deptmanager` | `MgrPass@123` | Department Manager | `hr.html` |
| `employee1` | `EmpPass@123` | Employee | `user.html` |

*(Change default passwords before using in a shared or public environment.)*

---

## API Overview

- **Health & Discovery:** `GET /api/health`, `GET /api/openapi`
- **Auth:** `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/change-password`, `POST /api/auth/forgot-password`, `PATCH /api/auth/preferences`, `GET /api/auth/sessions`, `DELETE /api/auth/sessions/{id}`, `GET /api/auth/activity`
- **Dashboards:** `GET /api/dashboard/admin`, `GET /api/dashboard/hr`, `GET /api/dashboard/employee`
- **Employees:** `GET /api/employees`, `GET /api/employees/{id}`, `POST /api/employees`, `PUT /api/employees/{id}`, `PATCH /api/employees/{id}/status`
- **Departments & Designations:** `GET/POST /api/departments`, `GET/PUT/DELETE /api/departments/{id}`, `GET/POST /api/departments/designations`
- **Roles & Permissions:** `GET/POST /api/roles`, `GET /api/permissions`, `PUT /api/roles/{id}/permissions`, `PUT /api/users/{id}/roles`
- **Attendance:** `POST /api/attendance/check-in`, `POST /api/attendance/check-out`, `GET /api/attendance/my`, `GET /api/attendance`, `GET/POST /api/attendance/corrections`, `PATCH /api/attendance/corrections/{id}/review`
- **Leaves:** `GET /api/leaves/types`, `GET /api/leaves/balance`, `POST /api/leaves`, `GET /api/leaves/my`, `GET /api/leaves`, `PATCH /api/leaves/{id}/approve|reject|cancel`
- **Reports:** `GET /api/reports/employees|attendance|leaves` (`?format=csv` supported)
- **Admin:** `GET/POST /api/admin/users`, `PUT/DELETE /api/admin/users/{id}`, `PATCH /api/admin/users/{id}/reset-password|unlock`, `GET /api/admin/audit-logs`, `GET /api/admin/stats`, `POST /api/admin/sessions/cleanup`

---

## Vercel Deployment

The `api/` directory consolidates the complete EMS backend into **4 serverless functions** (`health.js`, `auth.js`, `admin.js`, `ems.js`, plus shared helper `_store.js`), well within Vercel Hobby's 12-function limit, with full URL rewrites in [vercel.json](vercel.json).

> **Note:** The Vercel serverless layer uses an in-memory store (`Cloud Memory Store`) that resets on cold starts — ideal for live demos and testing. For permanent production persistence, host the ASP.NET Core backend with SQL Server (e.g., Azure SQL / AWS RDS / VPS).

### Recommended Vercel Environment Variables
- `SESSION_SECRET` — Strong random secret for HMAC-SHA256 session token signing.
- `ADMIN_REGISTRATION_CODE` *(optional)* — If set, requires this code when someone registers as an **Admin** account.

### Live Links
- **Production:** https://hello-buddy-three.vercel.app/
Main link - https://employee-managemet-system-five.vercel.app/
12th Update - https://hello-buddy-three.vercel.app/index.html
- **Repository:** https://github.com/shahriarrahi7/login-page-3
