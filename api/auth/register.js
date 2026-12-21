const {
    hashPassword,
    normalizeRole,
    cleanOptional,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp,
    validateNewUser
} = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });

    const { username, password, confirmPassword, role, fullName, email } = req.body || {};
    const validationError = validateNewUser(username, password, confirmPassword, email);
    if (validationError) {
        return res.status(400).json({ message: validationError });
    }

    const store = getStore();
    const trimmed = String(username).trim();
    const existing = store.users.find(u => u.username.toLowerCase() === trimmed.toLowerCase());
    if (existing) {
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
    writeAudit(newUser.id, newUser.username, 'REGISTER', `Account registered with role '${registeredRole}'.`, getClientIp(req));

    return res.status(201).json({
        message: `Registration successful as ${registeredRole.toUpperCase()}! Welcome to Hello Buddy.`,
        id: newUser.id,
        username: newUser.username,
        role: newUser.role,
        createdAt: newUser.createdAt
    });
};
