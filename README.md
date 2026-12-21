# Hello Buddy — Full-Stack Authentication & Role-Based Admin System

<img width="1854" height="871" alt="Hello Buddy Screenshot" src="https://github.com/user-attachments/assets/9bb7abef-50e9-4e16-89ff-a4e5193c79f2" />

A full-stack role-based authentication web application featuring a 3D flip Login/Registration portal, Admin Command Center, and Member Hub — built with **ASP.NET Core 10**, **Microsoft SQL Server**, **Vanilla HTML/CSS/JS**, and compatible **Vercel Serverless Functions**.

## Security & Architecture Highlights

- **Real Database Persistence (SQL Server)**:
  - All registrations, admin-created users/admins, edits, password changes, preferences, sessions, and audit logs are saved directly to `UserAuthDB`.
  - No silent `localStorage` fallback that fakes saving when the API is offline.
  - Automatic schema verification and migration on backend startup (`Users`, `UserSessions`, `AuditLogs`).
- **Back/Forward Navigation & Session Security**:
  - Cryptographically random session tokens stored **hashed (SHA-256)** in SQL Server `UserSessions` and held strictly in `sessionStorage`.
  - `Cache-Control: no-store, no-cache, must-revalidate, private` headers prevent bfcache caching of protected pages.
  - Navigating Back/Forward (`pageshow` / `NavigationTiming` `back_forward`) or returning to `index.html` automatically revokes the session on the server and requires fresh login.
  - Protected dashboards remain hidden (`auth-checking`) until `GET /api/auth/me` verifies the session and role on the server.
  - 15-minute inactivity auto-logout timer with a 60-second countdown warning modal.
- **Hardened Password & Account Protection**:
  - **PBKDF2 SHA-256** hashing (100,000 iterations, random 16-byte salt, fixed-time comparison).
  - Account lockout after **5 consecutive failed login attempts** (15-minute lockout).
  - Password strength meter and strong password generator inside Admin modals.
  - Admin endpoints strictly enforce authenticated `admin` role (`401` / `403`).
  - Self-protection: admins cannot delete, disable, or demote their own signed-in account.
  - Static file protection blocks direct access to `/backend`, `.sql`, `.bat`, `.csproj`, `.cs`, and config `.json` files.

## Standard Features

- **Login & Registration Portal (`index.html`)**
  - Smooth CSS 3D flip card animation.
  - Live database/API connection status indicator.
  - Remember username (never stores passwords or bypass tokens).
  - Password strength meter & live confirm-password validation.
  - Forgot Password request modal (`POST /api/auth/forgot-password`).
- **Admin Command Center (`admin.html`)**
  - Full database CRUD: **Add User / Admin** modal, **Edit** user/role/status, **Reset Password**, **Unlock** locked accounts, and **Delete** with confirmation.
  - Live KPI cards: Total Accounts, Admins vs Members, Active Sessions, Locked Accounts, DB Engine.
  - Search + Filter chips (`All`, `Admins`, `Members`, `Active`, `Disabled / Locked`).
  - Real-time Audit Log terminal fed from SQL Server `AuditLogs`.
  - Purge Expired Sessions (`POST /api/admin/sessions/cleanup`).
  - Formula-safe CSV export and JSON security snapshot download.
- **Member Hub (`user.html`)**
  - Digital Member Pass displaying live DB ID, role tier, and member date.
  - Editable Full Name & Email persisted to the database.
  - Persisted preferences (`Login Alerts`, `2FA` preference).
  - Real Change Password form (verifies current password, revokes other active sessions).
  - Active Sessions manager (view & revoke individual sessions).
  - Personal Account Activity timeline backed by `AuditLogs`.

## Local Setup

1. Ensure **SQL Server** is running locally (default connection string in `backend/appsettings.json`: `Server=localhost;Database=UserAuthDB;Trusted_Connection=True;TrustServerCertificate=True;`).
2. Run `create_database.sql` in SQL Server Management Studio (SSMS) — or simply start the backend, which auto-creates missing tables/columns and seeds an initial admin account **only if `Users` is empty**:
   - **Username:** `admin`
   - **Password:** `Admin@123` *(change immediately after first login)*
3. Start the backend server:
   - Double-click **`start-backend.bat`** (or run `dotnet run --project backend`).
4. Open **`http://localhost:5000`** in your browser.
   - *(Also works if you open `index.html` with Live Server on port 5500 while the backend runs on port 5000.)*

## API Endpoints

| Method | Endpoint | Access | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | DB connectivity & counts |
| `POST` | `/api/auth/register` | Public | Register new user/admin |
| `POST` | `/api/auth/login` | Public | Authenticate & issue session token |
| `POST` | `/api/auth/logout` | Auth | Revoke current session |
| `GET` | `/api/auth/me` | Auth | Verify session & load profile |
| `POST` | `/api/auth/change-password` | Auth | Update password & revoke other sessions |
| `PATCH` | `/api/auth/preferences` | Auth | Save full name, email & toggles |
| `GET` | `/api/auth/sessions` | Auth | List active sessions |
| `DELETE` | `/api/auth/sessions/{id}` | Auth | Revoke a session |
| `GET` | `/api/auth/activity` | Auth | Current user audit events |
| `POST` | `/api/auth/forgot-password` | Public | Log reset request |
| `GET` | `/api/admin/users` | Admin | List all users |
| `POST` | `/api/admin/users` | Admin | Create new user or admin |
| `PUT` | `/api/admin/users/{id}` | Admin | Edit user role/profile/status |
| `PATCH` | `/api/admin/users/{id}/reset-password` | Admin | Reset user password & unlock |
| `PATCH` | `/api/admin/users/{id}/unlock` | Admin | Unlock locked account |
| `DELETE` | `/api/admin/users/{id}` | Admin | Delete user account |
| `GET` | `/api/admin/audit-logs` | Admin | Latest 50 audit events |
| `GET` | `/api/admin/stats` | Admin | Summary KPI counts |
| `POST` | `/api/admin/sessions/cleanup` | Admin | Delete expired/revoked sessions |

## Vercel Deployment Note

The `api/` directory contains matching serverless endpoints using Node.js `crypto` (PBKDF2 SHA-256 + SHA-256 hashed session tokens). Because Vercel serverless memory resets on cold starts, connect a hosted SQL database for permanent cloud persistence.

- **Live Link:** https://hello-buddy-three.vercel.app/
- **GitHub Repo:** https://github.com/shahriarrahi7/login-page-3
