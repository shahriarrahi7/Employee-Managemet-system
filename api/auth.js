// Consolidated Vercel Serverless Function: /api/auth/*
// Keeps total serverless functions <= 3 (well within Vercel Hobby 12-function limit).
const {
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_MS,
    SESSION_MS,
    EXTENDED_SESSION_MS,
    hashPassword,
    verifyPassword,
    generateToken,
    hashToken,
    normalizeRole,
    isValidEmail,
    cleanOptional,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp,
    extractToken,
    authenticate,
    toSafeUser,
    validateNewUser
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
        const { username, password, confirmPassword, role, fullName, email } = req.body || {};
        const validationError = validateNewUser(username, password, confirmPassword, email);
        if (validationError) return res.status(400).json({ message: validationError });

        const trimmed = String(username).trim();
        if (store.users.some(u => u.username.toLowerCase() === trimmed.toLowerCase())) {
            return res.status(409).json({ message: 'This username or email is already registered.' });
        }

        const registeredRole = normalizeRole(role);
        const { hashBase64, saltBase64 } = hashPassword(password);
        const now = new Date().toISOString();

        const newUser = {
            id: store.nextUserId++,
            username: trimmed,
            fullName: cleanOptional(fullName, 120),
            email: cleanOptional(email, 150),
            passwordHash: hashBase64,
            passwordSalt: saltBase64,
            role: registeredRole,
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
        writeAudit(newUser.id, newUser.username, 'REGISTER', `Account registered with role '${registeredRole}'.`, ip);

        return res.status(201).json({
            message: `Registration successful as ${registeredRole.toUpperCase()}! Welcome to Hello Buddy.`,
            id: newUser.id,
            username: newUser.username,
            role: newUser.role,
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
        const user = store.users.find(u => u.username.toLowerCase() === trimmed.toLowerCase());

        if (!user) {
            writeAudit(null, trimmed, 'LOGIN_FAILED', 'Unknown username attempted login.', ip);
            return res.status(401).json({ message: 'Invalid username or password.' });
        }
        if (!user.isActive) {
            writeAudit(user.id, user.username, 'LOGIN_BLOCKED', 'Disabled account attempted login.', ip);
            return res.status(403).json({ message: 'Your account has been disabled. Please contact an administrator.' });
        }
        if (user.lockoutUntil && new Date(user.lockoutUntil).getTime() > Date.now()) {
            const minsLeft = Math.max(1, Math.ceil((new Date(user.lockoutUntil).getTime() - Date.now()) / 60000));
            writeAudit(user.id, user.username, 'LOGIN_BLOCKED', `Locked account attempted login (${minsLeft} min remaining).`, ip);
            return res.status(423).json({
                message: `Account temporarily locked due to multiple failed attempts. Try again in ${minsLeft} minute(s).`
            });
        }
        if (!verifyPassword(password, user.passwordHash, user.passwordSalt)) {
            user.failedLoginAttempts = (user.failedLoginAttempts || 0) + 1;
            if (user.failedLoginAttempts >= MAX_FAILED_ATTEMPTS) {
                user.lockoutUntil = new Date(Date.now() + LOCKOUT_MS).toISOString();
                writeAudit(user.id, user.username, 'ACCOUNT_LOCKED', `Account locked after ${user.failedLoginAttempts} failed attempts.`, ip);
                return res.status(423).json({ message: 'Too many failed attempts. Account locked for 15 minutes.' });
            }
            const remaining = MAX_FAILED_ATTEMPTS - user.failedLoginAttempts;
            writeAudit(user.id, user.username, 'LOGIN_FAILED', `Invalid password (${remaining} attempt(s) left).`, ip);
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
        const rawToken = generateToken(user, sessionId, expiresAt);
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

        const role = normalizeRole(user.role);
        writeAudit(user.id, user.username, 'LOGIN_SUCCESS', `Authenticated as '${role}'.`, ip);

        return res.status(200).json({
            message: 'Login successful! Welcome back.',
            token: rawToken,
            expiresAt,
            username: user.username,
            role,
            user: toSafeUser(user)
        });
    }

    // POST /api/auth/logout
    if (route === 'logout') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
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
            writeAudit(session.userId, user?.username, action, `Session ended (${reason}).`, ip);
        }
        return res.status(200).json({ message: 'Logged out and session revoked.' });
    }

    // POST /api/auth/forgot-password
    if (route === 'forgot-password') {
        if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });
        const { username } = req.body || {};
        if (!username || !String(username).trim()) {
            return res.status(400).json({ message: 'Please enter your username or email.' });
        }
        writeAudit(null, String(username).trim(), 'PASSWORD_RESET_REQUESTED', 'Password reset requested from login page.', ip);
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
            s => s.userId === auth.user.id && !s.isRevoked && new Date(s.expiresAt).getTime() > now
        ).length;

        return res.status(200).json({
            user: toSafeUser(auth.user),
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
        const { currentPassword, newPassword, confirmPassword } = req.body || {};
        if (!currentPassword) return res.status(400).json({ message: 'Current password is required.' });
        if (!newPassword || String(newPassword).length < 6) return res.status(400).json({ message: 'New password must be at least 6 characters long.' });
        if (newPassword !== confirmPassword) return res.status(400).json({ message: 'New passwords do not match.' });
        if (currentPassword === newPassword) return res.status(400).json({ message: 'New password must be different from your current password.' });

        if (!verifyPassword(currentPassword, auth.user.passwordHash, auth.user.passwordSalt)) {
            writeAudit(auth.user.id, auth.user.username, 'PASSWORD_CHANGE_FAILED', 'Incorrect current password.', ip);
            return res.status(400).json({ message: 'Current password is incorrect.' });
        }

        const { hashBase64, saltBase64 } = hashPassword(newPassword);
        auth.user.passwordHash = hashBase64;
        auth.user.passwordSalt = saltBase64;
        auth.user.updatedAt = new Date().toISOString();

        let revoked = 0;
        store.sessions.forEach(s => {
            if (s.userId === auth.user.id && s.id !== auth.session.id && !s.isRevoked) {
                s.isRevoked = true;
                revoked++;
            }
        });

        writeAudit(auth.user.id, auth.user.username, 'PASSWORD_CHANGED', `Password updated via PBKDF2 SHA-256. Revoked ${revoked} other session(s).`, ip);
        return res.status(200).json({ message: 'Password updated successfully!', revokedOtherSessions: revoked });
    }

    // PATCH /api/auth/preferences
    if (route === 'preferences') {
        if (req.method !== 'PATCH') return res.status(405).json({ message: 'Method Not Allowed' });
        const { fullName, email, loginAlertsEnabled, twoFactorEnabled } = req.body || {};
        const nextEmail = email === undefined ? auth.user.email : cleanOptional(email, 150);
        if (nextEmail && !isValidEmail(nextEmail)) {
            return res.status(400).json({ message: 'Please enter a valid email address.' });
        }
        if (fullName !== undefined) auth.user.fullName = cleanOptional(fullName, 120);
        if (email !== undefined) auth.user.email = nextEmail;
        if (typeof loginAlertsEnabled === 'boolean') auth.user.loginAlertsEnabled = loginAlertsEnabled;
        if (typeof twoFactorEnabled === 'boolean') auth.user.twoFactorEnabled = twoFactorEnabled;
        auth.user.updatedAt = new Date().toISOString();

        writeAudit(auth.user.id, auth.user.username, 'PREFERENCES_UPDATED',
            `Updated profile/preferences (LoginAlerts=${auth.user.loginAlertsEnabled}, 2FA=${auth.user.twoFactorEnabled}).`, ip);

        return res.status(200).json({
            message: 'Profile & preferences saved.',
            fullName: auth.user.fullName,
            email: auth.user.email,
            loginAlertsEnabled: auth.user.loginAlertsEnabled,
            twoFactorEnabled: auth.user.twoFactorEnabled
        });
    }

    // GET /api/auth/activity
    if (route === 'activity') {
        if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });
        const logs = store.auditLogs
            .filter(l => l.userId === auth.user.id || (l.username && l.username.toLowerCase() === auth.user.username.toLowerCase()))
            .slice(0, 15);
        return res.status(200).json(logs);
    }

    // GET|DELETE /api/auth/sessions
    if (route === 'sessions') {
        const now = Date.now();
        if (req.method === 'GET') {
            const list = store.sessions
                .filter(s => s.userId === auth.user.id && !s.isRevoked && new Date(s.expiresAt).getTime() > now)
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
            const session = store.sessions.find(s => s.id === id && s.userId === auth.user.id);
            if (!session) return res.status(404).json({ message: 'Session not found.' });
            session.isRevoked = true;
            writeAudit(auth.user.id, auth.user.username, 'SESSION_REVOKED', `User revoked session #${id}.`, ip);
            return res.status(200).json({ message: 'Session revoked successfully.', revokedCurrent: id === auth.session.id });
        }
        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    return res.status(404).json({ message: 'Auth endpoint not found.' });
};
