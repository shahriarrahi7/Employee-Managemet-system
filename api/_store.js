// Shared secure store for Vercel serverless deployment (Hello Buddy EMS v2).
// Uses Node.js built-in crypto with PBKDF2 SHA-256 (100,000 iterations) AND HMAC-SHA256 signed
// session tokens carrying RBAC claims so separate Vercel containers verify permissions consistently.
const crypto = require('crypto');

const ITERATIONS = 100000;
const SALT_LEN = 16;
const HASH_LEN = 32;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const SESSION_MS = 30 * 60 * 1000;
const EXTENDED_SESSION_MS = 120 * 60 * 1000;

const SYSTEM_ROLES = {
    SUPER_ADMIN: 'Super Admin',
    HR_MANAGER: 'HR Manager',
    DEPT_MANAGER: 'Department Manager',
    EMPLOYEE: 'Employee'
};

const PERMISSION_DEFS = [
    { name: 'ViewEmployees', category: 'Employees', description: 'View employee directory and details' },
    { name: 'CreateEmployee', category: 'Employees', description: 'Add new employee records' },
    { name: 'UpdateEmployee', category: 'Employees', description: 'Update employee details and activation status' },
    { name: 'ManageDepartments', category: 'Departments', description: 'Create, edit, and deactivate departments and designations' },
    { name: 'ViewAttendance', category: 'Attendance', description: 'View employee attendance records' },
    { name: 'ManageAttendance', category: 'Attendance', description: 'Manage attendance records and approve corrections' },
    { name: 'ApplyLeave', category: 'Leaves', description: 'Submit and cancel own leave requests' },
    { name: 'ApproveLeave', category: 'Leaves', description: 'Approve or reject employee leave requests' },
    { name: 'ManageUsers', category: 'Administration', description: 'Create, edit, lock/unlock, reset passwords for user accounts' },
    { name: 'ViewReports', category: 'Reports', description: 'View and export business reports' },
    { name: 'ManageRoles', category: 'Administration', description: 'Manage roles, permissions, and user role assignments' },
    { name: 'ViewAuditLogs', category: 'Security', description: 'View security and system audit trail' }
];

const SIGNING_SECRET = process.env.SESSION_SECRET ||
    crypto.createHash('sha256').update(`hello-buddy-ems-v2:${process.env.VERCEL_PROJECT_ID || 'local-dev'}`).digest();

function hashPassword(password) {
    const salt = crypto.randomBytes(SALT_LEN);
    const hash = crypto.pbkdf2Sync(String(password), salt, ITERATIONS, HASH_LEN, 'sha256');
    return {
        hashBase64: hash.toString('base64'),
        saltBase64: salt.toString('base64')
    };
}

function verifyPassword(password, storedHashBase64, storedSaltBase64) {
    if (!storedHashBase64 || !storedSaltBase64) return false;
    const salt = Buffer.from(storedSaltBase64, 'base64');
    const expected = Buffer.from(storedHashBase64, 'base64');
    const actual = crypto.pbkdf2Sync(String(password), salt, ITERATIONS, HASH_LEN, 'sha256');
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
}

function hashToken(rawToken) {
    return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

function isValidEmail(email) {
    return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(email || '').trim());
}

function cleanOptional(val, maxLen = 120) {
    if (val === null || val === undefined) return null;
    const s = String(val).trim();
    if (!s) return null;
    return s.length > maxLen ? s.slice(0, maxLen) : s;
}

function validatePasswordPolicy(password) {
    if (!password || String(password).length < 6) {
        return 'Password must be at least 6 characters long.';
    }
    if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
        return 'Password must include at least one letter and one number.';
    }
    return null;
}

function validateNewUser(username, password, confirmPassword, email) {
    if (!username || !String(username).trim()) return 'Username is required.';
    if (String(username).trim().length < 3) return 'Username must be at least 3 characters long.';
    if (email && !isValidEmail(email)) return 'Please enter a valid email address.';
    const pwdErr = validatePasswordPolicy(password);
    if (pwdErr) return pwdErr;
    if (password !== confirmPassword) return 'Passwords do not match.';
    return null;
}

function normalizeRoleName(role) {
    const r = String(role || '').trim().toLowerCase();
    if (r === 'admin' || r === 'super admin' || r === 'superadmin') return SYSTEM_ROLES.SUPER_ADMIN;
    if (r === 'hr' || r === 'hr manager' || r === 'hrmanager') return SYSTEM_ROLES.HR_MANAGER;
    if (r === 'manager' || r === 'department manager' || r === 'deptmanager') return SYSTEM_ROLES.DEPT_MANAGER;
    return SYSTEM_ROLES.EMPLOYEE;
}

function getPrimaryRole(roleNames) {
    const list = Array.isArray(roleNames) ? roleNames : [];
    if (list.some(r => r === SYSTEM_ROLES.SUPER_ADMIN)) return SYSTEM_ROLES.SUPER_ADMIN;
    if (list.some(r => r === SYSTEM_ROLES.HR_MANAGER)) return SYSTEM_ROLES.HR_MANAGER;
    if (list.some(r => r === SYSTEM_ROLES.DEPT_MANAGER)) return SYSTEM_ROLES.DEPT_MANAGER;
    return list[0] || SYSTEM_ROLES.EMPLOYEE;
}

function getDashboardForRole(roleNames) {
    const primary = getPrimaryRole(roleNames);
    if (primary === SYSTEM_ROLES.SUPER_ADMIN) return 'admin.html';
    if (primary === SYSTEM_ROLES.HR_MANAGER || primary === SYSTEM_ROLES.DEPT_MANAGER) return 'hr.html';
    return 'user.html';
}

function escapeCsvCell(val) {
    let s = String(val ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    if (/[",\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
    return s;
}

function generateNextEmployeeCode(store) {
    const year = new Date().getUTCFullYear();
    const prefix = `HB-${year}-`;
    let maxNum = 0;
    for (const e of store.employees) {
        if (String(e.employeeCode || '').startsWith(prefix)) {
            const n = parseInt(e.employeeCode.slice(prefix.length), 10);
            if (!Number.isNaN(n) && n > maxNum) maxNum = n;
        }
    }
    return `${prefix}${String(maxNum + 1).padStart(4, '0')}`;
}

function ensureLeaveBalancesForEmployee(store, employeeId, year = new Date().getUTCFullYear()) {
    for (const lt of store.leaveTypes) {
        if (!lt.isActive) continue;
        const exists = store.leaveBalances.some(
            b => b.employeeId === employeeId && b.leaveTypeId === lt.id && b.year === year
        );
        if (!exists) {
            store.leaveBalances.push({
                id: store.nextBalanceId++,
                employeeId,
                leaveTypeId: lt.id,
                year,
                allocatedDays: lt.defaultDaysPerYear,
                usedDays: 0
            });
        }
    }
}

function getStore() {
    if (!global.__HB_EMS_STORE) {
        const now = new Date().toISOString();
        const year = new Date().getUTCFullYear();
        const sixMonthsAgo = new Date(Date.now() - 180 * 86400000).toISOString().slice(0, 10);

        const permissions = PERMISSION_DEFS.map((p, idx) => ({
            id: idx + 1,
            name: p.name,
            category: p.category,
            description: p.description
        }));
        const permIdByName = Object.fromEntries(permissions.map(p => [p.name, p.id]));

        const roles = [
            {
                id: 1,
                name: SYSTEM_ROLES.SUPER_ADMIN,
                description: 'Full administrative access across all modules and security controls',
                isSystem: true,
                permissionIds: permissions.map(p => p.id),
                createdAt: now
            },
            {
                id: 2,
                name: SYSTEM_ROLES.HR_MANAGER,
                description: 'Manages employees, departments, attendance, leaves, and HR reports',
                isSystem: true,
                permissionIds: [
                    'ViewEmployees', 'CreateEmployee', 'UpdateEmployee',
                    'ManageDepartments', 'ViewAttendance', 'ManageAttendance',
                    'ApplyLeave', 'ApproveLeave', 'ViewReports'
                ].map(n => permIdByName[n]),
                createdAt: now
            },
            {
                id: 3,
                name: SYSTEM_ROLES.DEPT_MANAGER,
                description: 'Views team data, manages attendance corrections, and approves leaves',
                isSystem: true,
                permissionIds: [
                    'ViewEmployees', 'ViewAttendance', 'ManageAttendance',
                    'ApplyLeave', 'ApproveLeave', 'ViewReports'
                ].map(n => permIdByName[n]),
                createdAt: now
            },
            {
                id: 4,
                name: SYSTEM_ROLES.EMPLOYEE,
                description: 'Personal profile, daily check-in/out, leave requests, and own sessions',
                isSystem: true,
                permissionIds: ['ApplyLeave'].map(n => permIdByName[n]),
                createdAt: now
            }
        ];

        const departments = [
            { id: 1, name: 'Administration', code: 'ADMIN', description: 'Executive leadership and system administration', managerUserId: null, isActive: true, createdAt: now },
            { id: 2, name: 'Human Resources', code: 'HR', description: 'Talent acquisition, culture, attendance, and employee relations', managerUserId: null, isActive: true, createdAt: now },
            { id: 3, name: 'Engineering', code: 'ENG', description: 'Software development, architecture, and infrastructure', managerUserId: 3, isActive: true, createdAt: now },
            { id: 4, name: 'Quality Assurance', code: 'QA', description: 'Manual, automated, security, and regression testing', managerUserId: null, isActive: true, createdAt: now },
            { id: 5, name: 'Finance', code: 'FIN', description: 'Accounting, budgeting, and payroll operations', managerUserId: null, isActive: true, createdAt: now },
            { id: 6, name: 'Operations', code: 'OPS', description: 'Business operations and customer support', managerUserId: null, isActive: true, createdAt: now }
        ];

        const designations = [
            { id: 1, title: 'System Administrator', departmentId: 1, level: 'Lead', isActive: true, createdAt: now },
            { id: 2, title: 'HR Manager', departmentId: 2, level: 'Manager', isActive: true, createdAt: now },
            { id: 3, title: 'HR Executive', departmentId: 2, level: 'Mid', isActive: true, createdAt: now },
            { id: 4, title: 'Department Manager', departmentId: 3, level: 'Manager', isActive: true, createdAt: now },
            { id: 5, title: 'Senior Software Engineer', departmentId: 3, level: 'Senior', isActive: true, createdAt: now },
            { id: 6, title: 'Software Engineer', departmentId: 3, level: 'Mid', isActive: true, createdAt: now },
            { id: 7, title: 'Junior Software Engineer', departmentId: 3, level: 'Junior', isActive: true, createdAt: now },
            { id: 8, title: 'SQA Engineer', departmentId: 4, level: 'Mid', isActive: true, createdAt: now },
            { id: 9, title: 'Accountant', departmentId: 5, level: 'Mid', isActive: true, createdAt: now },
            { id: 10, title: 'Operations Specialist', departmentId: 6, level: 'Mid', isActive: true, createdAt: now }
        ];

        const leaveTypes = [
            { id: 1, name: 'Annual Leave', code: 'ANNUAL', defaultDaysPerYear: 18, isPaid: true, description: 'Paid annual vacation leave', isActive: true },
            { id: 2, name: 'Sick Leave', code: 'SICK', defaultDaysPerYear: 12, isPaid: true, description: 'Paid medical and health recovery leave', isActive: true },
            { id: 3, name: 'Casual Leave', code: 'CASUAL', defaultDaysPerYear: 10, isPaid: true, description: 'Short-notice personal or emergency leave', isActive: true },
            { id: 4, name: 'Parental Leave', code: 'PARENTAL', defaultDaysPerYear: 60, isPaid: true, description: 'Maternity or paternity leave', isActive: true },
            { id: 5, name: 'Unpaid Leave', code: 'UNPAID', defaultDaysPerYear: 30, isPaid: false, description: 'Approved unpaid leave of absence', isActive: true }
        ];

        const seedUsers = [
            { id: 1, username: 'superadmin', fullName: 'Super Administrator', email: 'superadmin@hellobuddy.local', pwd: hashPassword('Admin@123'), roleIds: [1], deptId: 1, desigId: 1 },
            { id: 2, username: 'hrmanager', fullName: 'Ayesha Rahman', email: 'hr@hellobuddy.local', pwd: hashPassword('HrPass@123'), roleIds: [2], deptId: 2, desigId: 2 },
            { id: 3, username: 'deptmanager', fullName: 'Tanvir Ahmed', email: 'manager@hellobuddy.local', pwd: hashPassword('MgrPass@123'), roleIds: [3], deptId: 3, desigId: 4 },
            { id: 4, username: 'employee1', fullName: 'Nadia Islam', email: 'nadia@hellobuddy.local', pwd: hashPassword('EmpPass@123'), roleIds: [4], deptId: 4, desigId: 8 }
        ];

        const users = seedUsers.map(su => ({
            id: su.id,
            username: su.username,
            fullName: su.fullName,
            email: su.email,
            passwordHash: su.pwd.hashBase64,
            passwordSalt: su.pwd.saltBase64,
            roleIds: [...su.roleIds],
            isActive: true,
            failedLoginAttempts: 0,
            lockoutUntil: null,
            lastLoginAt: null,
            twoFactorEnabled: false,
            loginAlertsEnabled: true,
            createdAt: now,
            updatedAt: null
        }));

        const employees = seedUsers.map((su, idx) => ({
            id: idx + 1,
            employeeCode: `HB-${year}-${String(idx + 1).padStart(4, '0')}`,
            fullName: su.fullName,
            email: su.email,
            phone: `+880-1700-00000${su.id}`,
            address: 'Dhaka, Bangladesh',
            departmentId: su.deptId,
            designationId: su.desigId,
            userId: su.id,
            joiningDate: sixMonthsAgo,
            employmentStatus: 'Active',
            isActive: true,
            createdAt: now,
            updatedAt: null
        }));

        const store = {
            nextUserId: 5,
            nextEmployeeId: 5,
            nextDepartmentId: 7,
            nextDesignationId: 11,
            nextRoleId: 5,
            nextBalanceId: 1,
            nextAttendanceId: 1,
            nextCorrectionId: 1,
            nextLeaveRequestId: 1,
            nextSessionId: 1,
            nextAuditId: 2,
            revokedHashes: new Set(),
            permissions,
            roles,
            departments,
            designations,
            leaveTypes,
            users,
            employees,
            leaveBalances: [],
            leaveRequests: [],
            attendance: [],
            attendanceCorrections: [],
            sessions: [],
            auditLogs: [
                {
                    id: 1,
                    userId: null,
                    username: 'system',
                    action: 'INIT',
                    entityType: 'System',
                    entityId: null,
                    details: 'Hello Buddy EMS Cloud Store initialized (PBKDF2 SHA-256 + HMAC signed tokens). Connect SQL Server for permanent persistence.',
                    ipAddress: 'vercel',
                    createdAt: now
                }
            ]
        };

        for (const emp of employees) {
            ensureLeaveBalancesForEmployee(store, emp.id, year);
        }

        global.__HB_EMS_STORE = store;
    }

    if (!global.__HB_EMS_STORE.revokedHashes) {
        global.__HB_EMS_STORE.revokedHashes = new Set();
    }
    return global.__HB_EMS_STORE;
}

function getUserRolesAndPermissions(store, user) {
    const roleIds = Array.isArray(user.roleIds) ? user.roleIds : [];
    const roleObjs = store.roles.filter(r => roleIds.includes(r.id));
    const roleNames = roleObjs.length > 0 ? roleObjs.map(r => r.name) : [SYSTEM_ROLES.EMPLOYEE];
    const permIdSet = new Set();
    for (const r of roleObjs) {
        for (const pid of (r.permissionIds || [])) permIdSet.add(pid);
    }
    const isSuperAdmin = roleNames.includes(SYSTEM_ROLES.SUPER_ADMIN);
    const permNames = isSuperAdmin
        ? store.permissions.map(p => p.name)
        : store.permissions.filter(p => permIdSet.has(p.id)).map(p => p.name);
    return {
        roleObjs,
        roleIds: roleObjs.map(r => r.id),
        roles: roleNames,
        permissions: Array.from(new Set(permNames)),
        role: getPrimaryRole(roleNames),
        dashboard: getDashboardForRole(roleNames),
        isSuperAdmin,
        isHrManager: roleNames.includes(SYSTEM_ROLES.HR_MANAGER),
        isDepartmentManager: roleNames.includes(SYSTEM_ROLES.DEPT_MANAGER)
    };
}

function buildAuthContext(store, user, session) {
    const rbac = getUserRolesAndPermissions(store, user);
    const emp = store.employees.find(e => e.userId === user.id) || null;
    const dept = emp ? store.departments.find(d => d.id === emp.departmentId) : null;
    return {
        session,
        user,
        userId: user.id,
        username: user.username,
        fullName: user.fullName,
        email: user.email,
        employeeId: emp ? emp.id : null,
        employeeCode: emp ? emp.employeeCode : null,
        employeeDepartmentId: emp ? emp.departmentId : null,
        employeeDepartmentName: dept ? dept.name : null,
        ...rbac,
        hasPermission: (perm) => rbac.isSuperAdmin || rbac.permissions.includes(perm)
    };
}

function generateToken(store, user, sessionId, expiresAtIso) {
    const rbac = getUserRolesAndPermissions(store, user);
    const emp = store.employees.find(e => e.userId === user.id) || null;
    const dept = emp ? store.departments.find(d => d.id === emp.departmentId) : null;
    const payload = {
        sid: sessionId,
        uid: user.id,
        un: user.username,
        fn: user.fullName || user.username,
        em: user.email || null,
        rids: rbac.roleIds,
        rls: rbac.roles,
        rl: rbac.role,
        pms: rbac.permissions,
        db: rbac.dashboard,
        eid: emp ? emp.id : null,
        ec: emp ? emp.employeeCode : null,
        did: emp ? emp.departmentId : null,
        dn: dept ? dept.name : null,
        tfa: Boolean(user.twoFactorEnabled),
        la: user.loginAlertsEnabled !== false,
        ca: user.createdAt || new Date().toISOString(),
        exp: new Date(expiresAtIso).getTime(),
        jti: crypto.randomBytes(8).toString('hex')
    };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto.createHmac('sha256', SIGNING_SECRET).update(body).digest('base64url');
    return `${body}.${sig}`;
}

function verifySignedToken(rawToken) {
    if (!rawToken || !rawToken.includes('.')) return null;
    const parts = rawToken.split('.');
    if (parts.length !== 2) return null;
    const [body, sig] = parts;
    const expected = crypto.createHmac('sha256', SIGNING_SECRET).update(body).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    try {
        const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
        if (!payload.exp || payload.exp <= Date.now()) return null;
        return payload;
    } catch {
        return null;
    }
}

function writeAudit(userId, username, action, details, ipAddress = 'unknown', entityType = 'Auth', entityId = null) {
    const store = getStore();
    store.auditLogs.unshift({
        id: store.nextAuditId++,
        userId: userId || null,
        username: username || 'system',
        action,
        entityType,
        entityId: entityId !== null && entityId !== undefined ? String(entityId) : null,
        details,
        ipAddress,
        createdAt: new Date().toISOString()
    });
    if (store.auditLogs.length > 2000) {
        store.auditLogs.length = 2000;
    }
}

function setSecurityHeaders(res, methods = 'GET,POST,PUT,PATCH,DELETE,OPTIONS') {
    const origin = res.req?.headers?.origin;
    if (origin) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Access-Control-Allow-Credentials', 'true');
        res.setHeader('Vary', 'Origin');
    } else {
        res.setHeader('Access-Control-Allow-Origin', '*');
    }
    res.setHeader('Access-Control-Allow-Methods', methods);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function getClientIp(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (fwd) return String(fwd).split(',')[0].trim();
    return req.socket?.remoteAddress || 'unknown';
}

function extractToken(req) {
    const auth = req.headers.authorization || '';
    if (auth.toLowerCase().startsWith('bearer ')) {
        const token = auth.slice(7).trim();
        if (token) return token;
    }
    const cookieHeader = req.headers.cookie || '';
    if (cookieHeader) {
        const match = cookieHeader.split(';').map(s => s.trim()).find(s => s.startsWith('hb_auth_token='));
        if (match) return decodeURIComponent(match.slice('hb_auth_token='.length));
    }
    return null;
}

function setAuthCookie(res, token, expiresAtIso) {
    const expires = new Date(expiresAtIso).toUTCString();
    res.setHeader('Set-Cookie', `hb_auth_token=${encodeURIComponent(token)}; Path=/; Expires=${expires}; HttpOnly; SameSite=Strict; Secure`);
}

function clearAuthCookie(res) {
    res.setHeader('Set-Cookie', 'hb_auth_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure');
}

function authenticate(req, touch = false) {
    const raw = extractToken(req);
    if (!raw) return null;
    const store = getStore();
    const tokenHash = hashToken(raw);
    if (store.revokedHashes.has(tokenHash)) return null;

    const now = Date.now();
    const session = store.sessions.find(s => s.tokenHash === tokenHash);
    if (session) {
        if (session.isRevoked || new Date(session.expiresAt).getTime() <= now) return null;
        const user = store.users.find(u => u.id === session.userId && u.isActive);
        if (!user) return null;
        const emp = store.employees.find(e => e.userId === user.id);
        if (emp && !emp.isActive) return null;
        if (touch) session.lastActivityAt = new Date().toISOString();
        return buildAuthContext(store, user, session);
    }

    // Cross-container HMAC-signed token fallback
    const payload = verifySignedToken(raw);
    if (!payload) return null;

    const existingUser = store.users.find(u => u.id === payload.uid);
    if (existingUser) {
        if (!existingUser.isActive) return null;
        const emp = store.employees.find(e => e.userId === existingUser.id);
        if (emp && !emp.isActive) return null;
        const syntheticSession = {
            id: payload.sid || 0,
            userId: existingUser.id,
            tokenHash,
            createdAt: new Date().toISOString(),
            lastActivityAt: new Date().toISOString(),
            expiresAt: new Date(payload.exp).toISOString(),
            ipAddress: getClientIp(req),
            userAgent: cleanOptional(req.headers['user-agent'], 255),
            isRevoked: false
        };
        return buildAuthContext(store, existingUser, syntheticSession);
    }

    const roleNames = Array.isArray(payload.rls) && payload.rls.length > 0
        ? payload.rls
        : [normalizeRoleName(payload.rl)];
    const permissions = Array.isArray(payload.pms) ? payload.pms : [];
    const role = getPrimaryRole(roleNames);
    const dashboard = payload.db || getDashboardForRole(roleNames);
    const isSuperAdmin = roleNames.includes(SYSTEM_ROLES.SUPER_ADMIN);
    const synthUser = {
        id: payload.uid,
        username: payload.un,
        fullName: payload.fn || payload.un,
        email: payload.em || null,
        roleIds: Array.isArray(payload.rids) ? payload.rids : [],
        isActive: true,
        failedLoginAttempts: 0,
        lockoutUntil: null,
        lastLoginAt: new Date().toISOString(),
        twoFactorEnabled: Boolean(payload.tfa),
        loginAlertsEnabled: payload.la !== false,
        createdAt: payload.ca || new Date().toISOString(),
        updatedAt: null
    };
    const synthSession = {
        id: payload.sid || 0,
        userId: synthUser.id,
        tokenHash,
        createdAt: new Date().toISOString(),
        lastActivityAt: new Date().toISOString(),
        expiresAt: new Date(payload.exp).toISOString(),
        ipAddress: getClientIp(req),
        userAgent: cleanOptional(req.headers['user-agent'], 255),
        isRevoked: false
    };

    return {
        session: synthSession,
        user: synthUser,
        userId: synthUser.id,
        username: synthUser.username,
        fullName: synthUser.fullName,
        email: synthUser.email,
        employeeId: payload.eid || null,
        employeeCode: payload.ec || null,
        employeeDepartmentId: payload.did || null,
        employeeDepartmentName: payload.dn || null,
        roleObjs: [],
        roleIds: synthUser.roleIds,
        roles: roleNames,
        permissions,
        role,
        dashboard,
        isSuperAdmin,
        isHrManager: roleNames.includes(SYSTEM_ROLES.HR_MANAGER),
        isDepartmentManager: roleNames.includes(SYSTEM_ROLES.DEPT_MANAGER),
        hasPermission: (perm) => isSuperAdmin || permissions.includes(perm)
    };
}

function toSafeUser(store, u) {
    const rbac = getUserRolesAndPermissions(store, u);
    const emp = store.employees.find(e => e.userId === u.id) || null;
    const lockoutMs = u.lockoutUntil ? new Date(u.lockoutUntil).getTime() : 0;
    return {
        id: u.id,
        username: u.username,
        fullName: u.fullName,
        email: u.email,
        role: rbac.role,
        roles: rbac.roles,
        roleIds: rbac.roleIds,
        permissions: rbac.permissions,
        dashboard: rbac.dashboard,
        employeeId: emp ? emp.id : null,
        employeeCode: emp ? emp.employeeCode : null,
        departmentId: emp ? emp.departmentId : null,
        isActive: Boolean(u.isActive),
        failedLoginAttempts: u.failedLoginAttempts || 0,
        lockoutUntil: u.lockoutUntil,
        isLocked: lockoutMs > Date.now(),
        twoFactorEnabled: Boolean(u.twoFactorEnabled),
        loginAlertsEnabled: Boolean(u.loginAlertsEnabled),
        lastLoginAt: u.lastLoginAt,
        createdAt: u.createdAt,
        updatedAt: u.updatedAt
    };
}

function toSafeAuthUser(store, authCtx) {
    const existing = store.users.find(u => u.id === authCtx.userId);
    if (existing) return toSafeUser(store, existing);
    return {
        id: authCtx.userId,
        username: authCtx.username,
        fullName: authCtx.fullName,
        email: authCtx.email,
        role: authCtx.role,
        roles: authCtx.roles,
        roleIds: authCtx.roleIds,
        permissions: authCtx.permissions,
        dashboard: authCtx.dashboard,
        employeeId: authCtx.employeeId,
        departmentId: authCtx.employeeDepartmentId,
        isActive: true,
        twoFactorEnabled: Boolean(authCtx.user.twoFactorEnabled),
        loginAlertsEnabled: Boolean(authCtx.user.loginAlertsEnabled),
        lastLoginAt: authCtx.user.lastLoginAt,
        createdAt: authCtx.user.createdAt
    };
}

module.exports = {
    SYSTEM_ROLES,
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_MS,
    SESSION_MS,
    EXTENDED_SESSION_MS,
    hashPassword,
    verifyPassword,
    generateToken,
    hashToken,
    normalizeRoleName,
    getPrimaryRole,
    getDashboardForRole,
    isValidEmail,
    cleanOptional,
    validatePasswordPolicy,
    validateNewUser,
    escapeCsvCell,
    generateNextEmployeeCode,
    ensureLeaveBalancesForEmployee,
    getStore,
    getUserRolesAndPermissions,
    writeAudit,
    setSecurityHeaders,
    setAuthCookie,
    clearAuthCookie,
    getClientIp,
    extractToken,
    authenticate,
    toSafeUser,
    toSafeAuthUser
};
