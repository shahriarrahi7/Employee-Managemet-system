// Consolidated Vercel Serverless Function: /api/auth/*
const {
    SYSTEM_ROLES,
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_MS,
    SESSION_MS,
    EXTENDED_SESSION_MS,
    hashPassword,
    verifyPassword,
    generateToken,
    hashToken,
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
    setAuthCookie,
    clearAuthCookie,
    getClientIp,
    extractToken,
    authenticate,
    toSafeUser,
    toSafeAuthUser
} = require('./_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const route = String(req.query?.route || '').toLowerCase();
    const id = Number(req.query?.id || (req.body && req.body.id));
    const store = getStore();
    const ip = getClientIp(req);

    // POST /api/auth/register
    if (route === 'register') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        const { username, password, confirmPassword, role, fullName, email, adminCode } = req.body || {};
        const validationError = validateNewUser(username, password, confirmPassword, email);
        if (validationError) return res.status(400).json({ message: validationError });

        const trimmed = String(username).trim();
        const cleanEmail = cleanOptional(email, 150);
        if (store.users.some(u => u.username.toLowerCase() === trimmed.toLowerCase())) {
            return res.status(409).json({ message: 'This username is already registered.' });
        }
        if (cleanEmail && store.users.some(u => u.email && u.email.toLowerCase() === cleanEmail.toLowerCase())) {
            return res.status(409).json({ message: 'This email address is already registered.' });
        }

        const requestedRole = String(role || '').trim().toLowerCase();
        const isAdminAccount = requestedRole === 'admin' || requestedRole === 'super admin' || requestedRole === 'superadmin';

        // Optional environment gate: if ADMIN_REGISTRATION_CODE is set in Vercel, enforce it
        const requiredCode = process.env.ADMIN_REGISTRATION_CODE || '';
        if (isAdminAccount && requiredCode && String(adminCode || '').trim() !== requiredCode) {
            return res.status(403).json({ message: 'A valid admin registration code is required to create an Admin account.' });
        }

        const targetRoleName = isAdminAccount ? SYSTEM_ROLES.SUPER_ADMIN : SYSTEM_ROLES.EMPLOYEE;
        const roleObj = store.roles.find(r => r.name === targetRoleName);
        if (!roleObj) return res.status(500).json({ message: `Role '${targetRoleName}' is not configured.` });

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
            isActive: true,
            failedLoginAttempts: 0,
            lockoutUntil: null,
            lastLoginAt: null,
            twoFactorEnabled: false,
            loginAlertsEnabled: true,
            createdAt: now,
            updatedAt: null
        };
        store.users.unshift(newUser);

        // Auto-create linked employee record + leave balances
        const prefCode = isAdminAccount ? 'ADMIN' : 'OPS';
        const dept = store.departments.find(d => d.isActive && d.code === prefCode)
                  || store.departments.find(d => d.isActive);
        if (dept) {
            const safeSlug = trimmed.toLowerCase().replace(/[^a-z0-9]/g, '') || 'user';
            let empEmail = cleanEmail || `${safeSlug}.${newUser.id}@hellobuddy.local`;
            if (store.employees.some(e => e.email.toLowerCase() === empEmail.toLowerCase())) {
                empEmail = `${safeSlug}.${newUser.id}@hellobuddy.local`;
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
                employmentStatus: 'Active',
                isActive: true,
                createdAt: now,
                updatedAt: null
            };
            store.employees.push(emp);
            ensureLeaveBalancesForEmployee(store, emp.id, new Date().getUTCFullYear());
        }

        writeAudit(newUser.id, newUser.username, 'REGISTER', `Public account registered with ${targetRoleName} role.`, ip, 'User', newUser.id);

        return res.status(201).json({
            message: `Account created successfully as ${targetRoleName}! You can now sign in.`,
            id: newUser.id,
            username: newUser.username,
            role: targetRoleName,
            createdAt: newUser.createdAt
        });
    }

    // POST /api/auth/login
    if (route === 'login') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        const { username, password, rememberMe } = req.body || {};
        if (!username || !String(username).trim() || !password) {
            return res.status(400).json({ message: 'Username and password are required.' });
        }

        const trimmed = String(username).trim();
        const userAgent = cleanOptional(req.headers['user-agent'], 255);
        const user = store.users.find(u => u.username.toLowerCase() === trimmed.toLowerCase())
            || store.users.find(u => u.email && u.email.toLowerCase() === trimmed.toLowerCase());

        if (!user) {
            writeAudit(null, trimmed, 'LOGIN_FAILED', 'Unknown username attempted login.', ip, 'User');
            return res.status(401).json({ message: 'Invalid username or password.' });
        }
        if (!user.isActive) {
            writeAudit(user.id, user.username, 'LOGIN_BLOCKED', 'Disabled account attempted login.', ip, 'User', user.id);
            return res.status(403).json({ message: 'Your account has been disabled. Please contact an administrator.' });
        }
        if (user.lockoutUntil && new Date(user.lockoutUntil).getTime() > Date.now()) {
            const minsLeft = Math.max(1, Math.ceil((new Date(user.lockoutUntil).getTime() - Date.now()) / 60000));
            writeAudit(user.id, user.username, 'LOGIN_BLOCKED', `Locked account attempted login (${minsLeft} min remaining).`, ip, 'User', user.id);
            return res.status(423).json({
                message: `Account temporarily locked due to multiple failed attempts. Try again in ${minsLeft} minute(s).`
            });
        }
        if (!verifyPassword(password, user.passwordHash, user.passwordSalt)) {
            user.failedLoginAttempts = (user.failedLoginAttempts || 0) + 1;
            if (user.failedLoginAttempts >= MAX_FAILED_ATTEMPTS) {
                user.lockoutUntil = new Date(Date.now() + LOCKOUT_MS).toISOString();
                writeAudit(user.id, user.username, 'ACCOUNT_LOCKED', `Account locked after ${user.failedLoginAttempts} failed attempts.`, ip, 'User', user.id);
                return res.status(423).json({ message: 'Too many failed attempts. Account locked for 15 minutes.' });
            }
            const remaining = MAX_FAILED_ATTEMPTS - user.failedLoginAttempts;
            writeAudit(user.id, user.username, 'LOGIN_FAILED', `Invalid password (${remaining} attempt(s) left).`, ip, 'User', user.id);
            return res.status(401).json({
                message: `Invalid username or password. ${remaining} attempt(s) remaining before temporary lockout.`
            });
        }

        const nowIso = new Date().toISOString();
        const lifetimeMs = rememberMe ? EXTENDED_SESSION_MS : SESSION_MS;
        const expiresAt = new Date(Date.now() + lifetimeMs).toISOString();

        user.failedLoginAttempts = 0;
        user.lockoutUntil = null;
        user.lastLoginAt = nowIso;

        const sessionId = store.nextSessionId++;
        const rawToken = generateToken(store, user, sessionId, expiresAt);
        store.sessions.push({
            id: sessionId,
            userId: user.id,
            tokenHash: hashToken(rawToken),
            createdAt: nowIso,
            lastActivityAt: nowIso,
            expiresAt,
            ipAddress: ip,
            userAgent,
            isRevoked: false
        });

        setAuthCookie(res, rawToken, expiresAt);

        const rbac = getUserRolesAndPermissions(store, user);
        writeAudit(user.id, user.username, 'LOGIN_SUCCESS', `Authenticated as '${rbac.role}'.`, ip, 'User', user.id);

        return res.status(200).json({
            message: 'Login successful! Welcome back.',
            token: rawToken,
            expiresAt,
            username: user.username,
            role: rbac.role,
            roles: rbac.roles,
            dashboard: rbac.dashboard,
            user: toSafeUser(store, user)
        });
    }

    // POST /api/auth/logout
    if (route === 'logout') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        clearAuthCookie(res);
        const raw = extractToken(req);
        if (!raw) return res.status(200).json({ message: 'Logged out.' });

        const tokenHash = hashToken(raw);
        store.revokedHashes.add(tokenHash);
        const session = store.sessions.find(s => s.tokenHash === tokenHash && !s.isRevoked);
        if (session) {
            session.isRevoked = true;
            const user = store.users.find(u => u.id === session.userId);
            const reason = String((req.body && req.body.reason) || 'logout').toLowerCase();
            const action = reason === 'back_forward' ? 'SESSION_REVOKED' : reason === 'timeout' ? 'SESSION_TIMEOUT' : 'LOGOUT';
            writeAudit(session.userId, user?.username, action, `Session ended (${reason}).`, ip, 'Session', session.id);
        }
        return res.status(200).json({ message: 'Logged out and session revoked.' });
    }

    // POST /api/auth/forgot-password
    if (route === 'forgot-password') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        const identifier = String((req.body && (req.body.usernameOrEmail || req.body.username)) || '').trim();
        if (!identifier) {
            return res.status(400).json({ message: 'Please enter your username or email.' });
        }
        writeAudit(null, identifier, 'PASSWORD_RESET_REQUESTED', 'Password reset requested from login page.', ip, 'User');
        return res.status(200).json({
            message: 'If an account matches that username or email, your reset request has been logged for administrator review.'
        });
    }

    // Authenticated routes below
    const auth = authenticate(req, route === 'me');
    if (!auth) {
        return res.status(401).json({ message: 'Session expired or invalid. Please log in again.' });
    }

    // GET /api/auth/me
    if (route === 'me') {
        if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });
        const now = Date.now();
        const activeSessionsCount = store.sessions.filter(
            s => s.userId === auth.userId && !s.isRevoked && new Date(s.expiresAt).getTime() > now
        ).length;

        return res.status(200).json({
            user: toSafeAuthUser(store, auth),
            session: {
                id: auth.session.id,
                createdAt: auth.session.createdAt,
                expiresAt: auth.session.expiresAt,
                activeSessionsCount
            }
        });
    }

    // POST /api/auth/change-password
    if (route === 'change-password') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        const user = store.users.find(u => u.id === auth.userId);
        if (!user) return res.status(404).json({ message: 'User account not found in active memory container. Please sign in again.' });

        const { currentPassword, newPassword, confirmPassword } = req.body || {};
        if (!currentPassword) return res.status(400).json({ message: 'Current password is required.' });
        const pwdErr = validatePasswordPolicy(newPassword);
        if (pwdErr) return res.status(400).json({ message: pwdErr });
        if (newPassword !== confirmPassword) return res.status(400).json({ message: 'New passwords do not match.' });
        if (currentPassword === newPassword) return res.status(400).json({ message: 'New password must be different from your current password.' });

        if (!verifyPassword(currentPassword, user.passwordHash, user.passwordSalt)) {
            writeAudit(user.id, user.username, 'PASSWORD_CHANGE_FAILED', 'Incorrect current password.', ip, 'User', user.id);
            return res.status(400).json({ message: 'Current password is incorrect.' });
        }

        const { hashBase64, saltBase64 } = hashPassword(newPassword);
        user.passwordHash = hashBase64;
        user.passwordSalt = saltBase64;
        user.updatedAt = new Date().toISOString();

        let revoked = 0;
        store.sessions.forEach(s => {
            if (s.userId === user.id && s.id !== auth.session.id && !s.isRevoked) {
                s.isRevoked = true;
                revoked++;
            }
        });

        writeAudit(user.id, user.username, 'PASSWORD_CHANGED', `Password updated via PBKDF2 SHA-256. Revoked ${revoked} other session(s).`, ip, 'User', user.id);
        return res.status(200).json({ message: 'Password updated successfully!', revokedOtherSessions: revoked });
    }

    // PATCH /api/auth/preferences
    if (route === 'preferences') {
        if (req.method !== 'PATCH') return res.status(405).json({ message: 'Method Not Allowed' });
        const user = store.users.find(u => u.id === auth.userId);
        if (!user) return res.status(404).json({ message: 'User account not found in active memory container.' });

        const { fullName, email, loginAlertsEnabled, twoFactorEnabled } = req.body || {};
        const nextEmail = email === undefined ? user.email : cleanOptional(email, 150);
        if (nextEmail && !isValidEmail(nextEmail)) {
            return res.status(400).json({ message: 'Please enter a valid email address.' });
        }
        if (fullName !== undefined) user.fullName = cleanOptional(fullName, 120);
        if (email !== undefined) user.email = nextEmail;
        if (typeof loginAlertsEnabled === 'boolean') user.loginAlertsEnabled = loginAlertsEnabled;
        if (typeof twoFactorEnabled === 'boolean') user.twoFactorEnabled = twoFactorEnabled;
        user.updatedAt = new Date().toISOString();

        const emp = store.employees.find(e => e.userId === user.id);
        if (emp && fullName !== undefined && user.fullName) emp.fullName = user.fullName;

        writeAudit(user.id, user.username, 'PREFERENCES_UPDATED',
            `Updated profile/preferences (LoginAlerts=${user.loginAlertsEnabled}, 2FA=${user.twoFactorEnabled}).`, ip, 'User', user.id);

        return res.status(200).json({
            message: 'Profile & preferences saved.',
            fullName: user.fullName,
            email: user.email,
            loginAlertsEnabled: user.loginAlertsEnabled,
            twoFactorEnabled: user.twoFactorEnabled
        });
    }

    // GET /api/auth/activity
    if (route === 'activity') {
        if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });
        const logs = store.auditLogs
            .filter(l => l.userId === auth.userId || (l.username && l.username.toLowerCase() === auth.username.toLowerCase()))
            .slice(0, 20);
        return res.status(200).json(logs);
    }

    // GET|DELETE /api/auth/sessions
    if (route === 'sessions') {
        const now = Date.now();
        if (req.method === 'GET') {
            const list = store.sessions
                .filter(s => s.userId === auth.userId && !s.isRevoked && new Date(s.expiresAt).getTime() > now)
                .map(s => ({
                    id: s.id,
                    isCurrent: s.id === auth.session.id,
                    createdAt: s.createdAt,
                    lastActivityAt: s.lastActivityAt,
                    expiresAt: s.expiresAt,
                    ipAddress: s.ipAddress || 'Unknown',
                    userAgent: s.userAgent || 'Browser'
                }));
            return res.status(200).json(list);
        }
        if (req.method === 'DELETE') {
            const session = store.sessions.find(s => s.id === id && s.userId === auth.userId);
            if (!session) return res.status(404).json({ message: 'Session not found.' });
            session.isRevoked = true;
            store.revokedHashes.add(session.tokenHash);
            writeAudit(auth.userId, auth.username, 'SESSION_REVOKED', `User revoked session #${id}.`, ip, 'Session', id);
            return res.status(200).json({ message: 'Session revoked successfully.', revokedCurrent: id === auth.session.id });
        }
        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    return res.status(404).json({ message: 'Auth endpoint not found.' });
};
