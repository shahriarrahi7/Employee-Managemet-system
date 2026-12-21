const {
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_MS,
    SESSION_MS,
    EXTENDED_SESSION_MS,
    verifyPassword,
    generateToken,
    hashToken,
    normalizeRole,
    cleanOptional,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp,
    toSafeUser
} = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });

    const { username, password, rememberMe } = req.body || {};
    if (!username || !String(username).trim() || !password) {
        return res.status(400).json({ message: 'Username and password are required.' });
    }

    const store = getStore();
    const trimmed = String(username).trim();
    const ip = getClientIp(req);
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

    const rawToken = generateToken();
    store.sessions.push({
        id: store.nextSessionId++,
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
};
