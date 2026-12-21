// Shared secure store for Vercel serverless deployment (fallback when MSSQL is unavailable).
// Uses Node.js built-in crypto with PBKDF2 SHA-256 (100,000 iterations) AND HMAC-SHA256 signed
// session tokens so api/auth.js and api/admin.js verify sessions consistently across containers.
const crypto = require('crypto');

const ITERATIONS = 100000;
const SALT_LEN = 16;
const HASH_LEN = 32;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const SESSION_MS = 30 * 60 * 1000;
const EXTENDED_SESSION_MS = 120 * 60 * 1000;

// Deterministic secret when SESSION_SECRET env var isn't set (set SESSION_SECRET in Vercel env for production)
const SIGNING_SECRET = process.env.SESSION_SECRET ||
    crypto.createHash('sha256').update(`hello-buddy-fallback:${process.env.VERCEL_PROJECT_ID || 'local-dev'}`).digest();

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

function generateToken(user, sessionId, expiresAtIso) {
    if (!user) return crypto.randomBytes(32).toString('base64url');
    const payload = {
        sid: sessionId,
        uid: user.id,
        un: user.username,
        fn: user.fullName || null,
        em: user.email || null,
        rl: normalizeRole(user.role),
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

function hashToken(rawToken) {
    return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

function normalizeRole(role) {
    return String(role || '').trim().toLowerCase() === 'admin' ? 'admin' : 'user';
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

function getStore() {
    if (!global.__HB_STORE) {
        const adminPwd = hashPassword('Admin@123');
        const userPwd = hashPassword('User@123');
        const now = new Date().toISOString();

        global.__HB_STORE = {
            nextUserId: 3,
            nextSessionId: 1,
            nextAuditId: 2,
            revokedHashes: new Set(),
            users: [
                {
                    id: 1,
                    username: 'admin',
                    fullName: 'System Administrator',
                    email: 'admin@hellobuddy.local',
                    passwordHash: adminPwd.hashBase64,
                    passwordSalt: adminPwd.saltBase64,
                    role: 'admin',
                    isActive: true,
                    failedLoginAttempts: 0,
                    lockoutUntil: null,
                    lastLoginAt: null,
                    twoFactorEnabled: false,
                    loginAlertsEnabled: true,
                    createdAt: now,
                    updatedAt: null
                },
                {
                    id: 2,
                    username: 'john_member',
                    fullName: 'John Member',
                    email: 'john@hellobuddy.local',
                    passwordHash: userPwd.hashBase64,
                    passwordSalt: userPwd.saltBase64,
                    role: 'user',
                    isActive: true,
                    failedLoginAttempts: 0,
                    lockoutUntil: null,
                    lastLoginAt: null,
                    twoFactorEnabled: false,
                    loginAlertsEnabled: true,
                    createdAt: now,
                    updatedAt: null
                }
            ],
            sessions: [],
            auditLogs: [
                {
                    id: 1,
                    userId: null,
                    username: 'system',
                    action: 'INIT',
                    details: 'Cloud session store initialized (PBKDF2 SHA-256 + HMAC signed tokens).',
                    ipAddress: 'vercel',
                    createdAt: now
                }
            ]
        };
    }
    if (!global.__HB_STORE.revokedHashes) {
        global.__HB_STORE.revokedHashes = new Set();
    }
    return global.__HB_STORE;
}

function writeAudit(userId, username, action, details, ipAddress = 'unknown') {
    const store = getStore();
    store.auditLogs.unshift({
        id: store.nextAuditId++,
        userId: userId || null,
        username: username || 'system',
        action,
        details,
        ipAddress,
        createdAt: new Date().toISOString()
    });
    if (store.auditLogs.length > 200) {
        store.auditLogs.length = 200;
    }
}

function setSecurityHeaders(res, methods = 'GET,POST,PUT,PATCH,DELETE,OPTIONS') {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', methods);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
}

function getClientIp(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (fwd) return String(fwd).split(',')[0].trim();
    return req.socket?.remoteAddress || 'unknown';
}

function extractToken(req) {
    const auth = req.headers.authorization || '';
    if (!auth.toLowerCase().startsWith('bearer ')) return null;
    const token = auth.slice(7).trim();
    return token || null;
}

function authenticate(req, touch = false) {
    const raw = extractToken(req);
    if (!raw) return null;
    const store = getStore();
    const tokenHash = hashToken(raw);
    if (store.revokedHashes.has(tokenHash)) return null;

    const now = Date.now();
    // 1. Check in-container session record first
    const session = store.sessions.find(s => s.tokenHash === tokenHash);
    if (session) {
        if (session.isRevoked || new Date(session.expiresAt).getTime() <= now) return null;
        const user = store.users.find(u => u.id === session.userId && u.isActive);
        if (!user) return null;
        if (touch) session.lastActivityAt = new Date().toISOString();
        return { session, user };
    }

    // 2. Fallback: verify HMAC-signed token (works across separate Vercel Lambda containers)
    const payload = verifySignedToken(raw);
    if (!payload) return null;

    const existingUser = store.users.find(u => u.id === payload.uid);
    if (existingUser && !existingUser.isActive) return null;

    const user = existingUser || {
        id: payload.uid,
        username: payload.un,
        fullName: payload.fn,
        email: payload.em,
        role: normalizeRole(payload.rl),
        isActive: true,
        failedLoginAttempts: 0,
        lockoutUntil: null,
        lastLoginAt: new Date().toISOString(),
        twoFactorEnabled: Boolean(payload.tfa),
        loginAlertsEnabled: payload.la !== false,
        createdAt: payload.ca || new Date().toISOString(),
        updatedAt: null
    };

    const syntheticSession = {
        id: payload.sid || 0,
        userId: user.id,
        tokenHash,
        createdAt: new Date().toISOString(),
        lastActivityAt: new Date().toISOString(),
        expiresAt: new Date(payload.exp).toISOString(),
        ipAddress: getClientIp(req),
        userAgent: cleanOptional(req.headers['user-agent'], 255),
        isRevoked: false
    };

    return { session: syntheticSession, user };
}

function toSafeUser(u) {
    const lockoutMs = u.lockoutUntil ? new Date(u.lockoutUntil).getTime() : 0;
    return {
        id: u.id,
        username: u.username,
        fullName: u.fullName,
        email: u.email,
        role: normalizeRole(u.role),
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

function validateNewUser(username, password, confirmPassword, email) {
    if (!username || !String(username).trim()) return 'Username or email is required.';
    if (String(username).trim().length < 3) return 'Username must be at least 3 characters long.';
    if (email && !isValidEmail(email)) return 'Please enter a valid email address.';
    if (!password || String(password).length < 6) return 'Password must be at least 6 characters long.';
    if (password !== confirmPassword) return 'Passwords do not match.';
    return null;
}

module.exports = {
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
};
