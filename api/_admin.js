// Consolidated Vercel Serverless Function: /api/admin/*
const {
    SYSTEM_ROLES,
    authenticate,
    hashPassword,
    normalizeRoleName,
    isValidEmail,
    cleanOptional,
    validatePasswordPolicy,
    validateNewUser,
    generateNextEmployeeCode,
    ensureLeaveBalancesForEmployee,
    getStore,
    getUserRolesAndPermissions,
    writeAudit,
    setSecurityHeaders,
    getClientIp,
    toSafeUser
} = require('./_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Authentication required. Please log in.' });

    const store = getStore();
    const ip = getClientIp(req);
    const route = String(req.query?.route || 'users').toLowerCase();
    const id = Number(req.query?.id || (req.body && req.body.id));
    const action = String(req.query?.action || '').toLowerCase();

    // GET /api/admin/audit-logs
    if (route === 'audit-logs') {
        if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });
        if (!auth.hasPermission('ViewAuditLogs')) {
            return res.status(403).json({ message: 'Forbidden. Missing ViewAuditLogs permission.' });
        }
        const limit = Math.min(2000, Math.max(1, Number(req.query?.limit) || 500));
        return res.status(200).json(store.auditLogs.slice(0, limit));
    }

    // All remaining admin routes require ManageUsers
    if (!auth.hasPermission('ManageUsers')) {
        return res.status(403).json({ message: 'Forbidden. Administrator access required.' });
    }

    // GET /api/admin/stats
    if (route === 'stats') {
        if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });
        const now = Date.now();
        return res.status(200).json({
            server: 'Vercel Serverless',
            database: 'Cloud Memory Store',
            mode: 'cloud-memory',
            totalUsers: store.users.length,
            adminCount: store.users.filter(u => getUserRolesAndPermissions(store, u).isSuperAdmin).length,
            memberCount: store.users.filter(u => !getUserRolesAndPermissions(store, u).isSuperAdmin).length,
            activeUsers: store.users.filter(u => u.isActive).length,
            lockedUsers: store.users.filter(u => u.lockoutUntil && new Date(u.lockoutUntil).getTime() > now).length,
            activeSessions: store.sessions.filter(s => !s.isRevoked && new Date(s.expiresAt).getTime() > now).length,
            totalAuditLogs: store.auditLogs.length
        });
    }

    // POST /api/admin/sessions/cleanup
    if (route === 'cleanup') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        const now = Date.now();
        const before = store.sessions.length;
        store.sessions = store.sessions.filter(s => !s.isRevoked && new Date(s.expiresAt).getTime() > now);
        const purged = before - store.sessions.length;
        writeAudit(auth.userId, auth.username, 'SESSIONS_CLEANED', `Purged ${purged} expired/revoked session(s).`, ip, 'Session');
        return res.status(200).json({ message: `Cleaned up ${purged} expired/revoked session(s).`, purgedCount: purged });
    }

    // /api/admin/users CRUD
    if (route === 'users') {
        if (req.method === 'GET') {
            return res.status(200).json(store.users.map(u => toSafeUser(store, u)));
        }

        if (req.method === 'POST') {
            const { username, password, confirmPassword, role, fullName, email, isActive } = req.body || {};
            const err = validateNewUser(username, password, confirmPassword ?? password, email);
            if (err) return res.status(400).json({ message: err });

            const trimmed = String(username).trim();
            const cleanEmail = cleanOptional(email, 150);
            if (store.users.some(u => u.username.toLowerCase() === trimmed.toLowerCase())) {
                return res.status(409).json({ message: `Username '${trimmed}' already exists.` });
            }
            if (cleanEmail && store.users.some(u => u.email && u.email.toLowerCase() === cleanEmail.toLowerCase())) {
                return res.status(409).json({ message: `Email '${cleanEmail}' is already registered.` });
            }

            const roleName = normalizeRoleName(role);
            if (roleName === SYSTEM_ROLES.SUPER_ADMIN && !auth.isSuperAdmin) {
                return res.status(403).json({ message: 'Only Super Admin can create Super Admin accounts.' });
            }
            const roleObj = store.roles.find(r => r.name === roleName) || store.roles.find(r => r.name === SYSTEM_ROLES.EMPLOYEE);

            const { hashBase64, saltBase64 } = hashPassword(password);
            const now = new Date().toISOString();
            const resolvedName = cleanOptional(fullName, 120) || trimmed;
            const newUser = {
                id: store.nextUserId++,
                username: trimmed,
                fullName: resolvedName,
                email: cleanEmail,
                passwordHash: hashBase64,
                passwordSalt: saltBase64,
                roleIds: [roleObj.id],
                isActive: isActive === undefined ? true : Boolean(isActive),
                failedLoginAttempts: 0,
                lockoutUntil: null,
                lastLoginAt: null,
                twoFactorEnabled: false,
                loginAlertsEnabled: true,
                createdAt: now,
                updatedAt: null
            };
            store.users.unshift(newUser);

            const prefCode = roleName === SYSTEM_ROLES.SUPER_ADMIN ? 'ADMIN' : 'OPS';
            const dept = store.departments.find(d => d.isActive && d.code === prefCode)
                || store.departments.find(d => d.isActive);
            if (dept) {
                const slug = trimmed.toLowerCase().replace(/[^a-z0-9]/g, '') || 'user';
                let empEmail = cleanEmail || `${slug}.${newUser.id}@hellobuddy.local`;
                if (store.employees.some(e => e.email.toLowerCase() === empEmail.toLowerCase())) {
                    empEmail = `${slug}.${newUser.id}@hellobuddy.local`;
                }
                const emp = {
                    id: store.nextEmployeeId++,
                    employeeCode: generateNextEmployeeCode(store),
                    fullName: resolvedName,
                    email: empEmail,
                    phone: null,
                    address: null,
                    departmentId: dept.id,
                    designationId: null,
                    userId: newUser.id,
                    joiningDate: now.slice(0, 10),
                    employmentStatus: newUser.isActive ? 'Active' : 'Inactive',
                    isActive: newUser.isActive,
                    createdAt: now,
                    updatedAt: null
                };
                store.employees.push(emp);
                ensureLeaveBalancesForEmployee(store, emp.id, new Date().getUTCFullYear());
            }

            writeAudit(auth.userId, auth.username, 'ADMIN_CREATE_USER', `Created ${roleName} account '${trimmed}' (ID #${newUser.id}).`, ip, 'User', newUser.id);
            return res.status(201).json({
                message: `Created '${trimmed}' (${roleName}) successfully!`,
                user: toSafeUser(store, newUser)
            });
        }

        if (req.method === 'PUT') {
            const target = store.users.find(u => u.id === id);
            if (!target) return res.status(404).json({ message: 'User not found.' });

            const { fullName, email, role, isActive } = req.body || {};
            const cleanEmail = email === undefined ? target.email : cleanOptional(email, 150);
            if (cleanEmail && !isValidEmail(cleanEmail)) {
                return res.status(400).json({ message: 'Please enter a valid email address.' });
            }
            if (cleanEmail && store.users.some(u => u.id !== target.id && u.email && u.email.toLowerCase() === cleanEmail.toLowerCase())) {
                return res.status(409).json({ message: 'Email already used by another user.' });
            }

            const newActive = isActive === undefined ? target.isActive : Boolean(isActive);
            let roleChanged = false;
            if (role !== undefined && role !== null && String(role).trim()) {
                const roleName = normalizeRoleName(role);
                if (target.id === auth.userId && roleName !== SYSTEM_ROLES.SUPER_ADMIN) {
                    return res.status(400).json({ message: 'You cannot demote your own Super Admin account.' });
                }
                const roleObj = store.roles.find(r => r.name === roleName);
                if (roleObj) {
                    target.roleIds = [roleObj.id];
                    roleChanged = true;
                }
            }

            if (target.id === auth.userId && !newActive) {
                return res.status(400).json({ message: 'You cannot disable your own administrator account.' });
            }

            target.fullName = fullName === undefined ? target.fullName : cleanOptional(fullName, 120);
            target.email = cleanEmail;
            target.isActive = newActive;
            target.updatedAt = new Date().toISOString();

            const emp = store.employees.find(e => e.userId === target.id);
            if (emp) {
                emp.isActive = newActive;
                emp.employmentStatus = newActive ? 'Active' : 'Inactive';
                if (target.fullName) emp.fullName = target.fullName;
            }

            if (!newActive) {
                store.sessions.forEach(s => {
                    if (s.userId === target.id) {
                        s.isRevoked = true;
                        store.revokedHashes.add(s.tokenHash);
                    }
                });
            }

            const rbac = getUserRolesAndPermissions(store, target);
            writeAudit(auth.userId, auth.username, 'ADMIN_UPDATE_USER', `Updated '${target.username}' (Role=${rbac.role}, Active=${newActive}${roleChanged ? ', role changed' : ''}).`, ip, 'User', target.id);
            return res.status(200).json({ message: `Updated '${target.username}' successfully.`, user: toSafeUser(store, target) });
        }

        if (req.method === 'PATCH') {
            const target = store.users.find(u => u.id === id);
            if (!target) return res.status(404).json({ message: 'User not found.' });

            if (action === 'unlock') {
                target.failedLoginAttempts = 0;
                target.lockoutUntil = null;
                target.updatedAt = new Date().toISOString();
                writeAudit(auth.userId, auth.username, 'ADMIN_UNLOCK_USER', `Unlocked account '${target.username}'.`, ip, 'User', target.id);
                return res.status(200).json({ message: `Account '${target.username}' unlocked.` });
            }

            if (action === 'reset-password') {
                const { newPassword } = req.body || {};
                const pwdErr = validatePasswordPolicy(newPassword);
                if (pwdErr) return res.status(400).json({ message: pwdErr });

                const { hashBase64, saltBase64 } = hashPassword(newPassword);
                target.passwordHash = hashBase64;
                target.passwordSalt = saltBase64;
                target.failedLoginAttempts = 0;
                target.lockoutUntil = null;
                target.updatedAt = new Date().toISOString();
                store.sessions.forEach(s => {
                    if (s.userId === target.id && !(target.id === auth.userId && s.id === auth.session.id)) {
                        s.isRevoked = true;
                        store.revokedHashes.add(s.tokenHash);
                    }
                });
                writeAudit(auth.userId, auth.username, 'ADMIN_RESET_PASSWORD', `Reset password for '${target.username}'.`, ip, 'User', target.id);
                return res.status(200).json({ message: `Password reset successfully for '${target.username}'.` });
            }

            return res.status(400).json({ message: 'Unsupported patch action.' });
        }

        if (req.method === 'DELETE') {
            if (id === auth.userId) {
                return res.status(400).json({ message: 'You cannot delete your own administrator account while signed in.' });
            }
            const idx = store.users.findIndex(u => u.id === id);
            if (idx === -1) return res.status(404).json({ message: 'User not found.' });
            const [removed] = store.users.splice(idx, 1);
            store.sessions.forEach(s => {
                if (s.userId === removed.id) {
                    s.isRevoked = true;
                    store.revokedHashes.add(s.tokenHash);
                }
            });
            writeAudit(auth.userId, auth.username, 'ADMIN_DELETE_USER', `Deleted user '${removed.username}' (ID #${removed.id}).`, ip, 'User', removed.id);
            return res.status(200).json({ message: `Deleted '${removed.username}' successfully.` });
        }

        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    return res.status(404).json({ message: 'Admin endpoint not found.' });
};
