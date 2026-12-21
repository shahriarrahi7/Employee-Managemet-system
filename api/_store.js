// Shared secure in-memory store for Vercel serverless deployment (fallback when MSSQL is unavailable).
// Uses Node.js built-in crypto with PBKDF2 SHA-256 (100,000 iterations) — no plaintext passwords.
const crypto = require('crypto');

const ITERATIONS = 100000;
const SALT_LEN = 16;
const HASH_LEN = 32;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const SESSION_MS = 30 * 60 * 1000;
const EXTENDED_SESSION_MS = 120 * 60 * 1000;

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

function generateToken() {
    return crypto.randomBytes(32).toString('base64url');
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
                    details: 'Cloud session store initialized (PBKDF2 SHA-256). Note: connect MSSQL or external DB for persistence across cold starts.',
                    ipAddress: 'vercel',
                    createdAt: now
                }
            ]
        };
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
    const now = Date.now();
    const session = store.sessions.find(
        s => s.tokenHash === tokenHash && !s.isRevoked && new Date(s.expiresAt).getTime() > now
    );
    if (!session) return null;
    const user = store.users.find(u => u.id === session.userId && u.isActive);
    if (!user) return null;
    if (touch) {
        session.lastActivityAt = new Date().toISOString();
    }
    return { session, user };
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
