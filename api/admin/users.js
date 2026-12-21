const {
    authenticate,
    hashPassword,
    normalizeRole,
    isValidEmail,
    cleanOptional,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp,
    toSafeUser,
    validateNewUser
} = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Authentication required. Please log in.' });
    if (normalizeRole(auth.user.role) !== 'admin') {
        return res.status(403).json({ message: 'Forbidden. Administrator access required.' });
    }

    const store = getStore();
    const ip = getClientIp(req);
    const id = Number(req.query?.id || (req.body && req.body.id));
    const action = String(req.query?.action || '').toLowerCase();

    if (req.method === 'GET') {
        return res.status(200).json(store.users.map(toSafeUser));
    }

    if (req.method === 'POST') {
        const { username, password, confirmPassword, role, fullName, email, isActive } = req.body || {};
        const err = validateNewUser(username, password, confirmPassword ?? password, email);
        if (err) return res.status(400).json({ message: err });

        const trimmed = String(username).trim();
        if (store.users.some(u => u.username.toLowerCase() === trimmed.toLowerCase())) {
            return res.status(409).json({ message: `Username '${trimmed}' already exists.` });
        }

        const { hashBase64, saltBase64 } = hashPassword(password);
        const cleanRole = normalizeRole(role);
        const newUser = {
            id: store.nextUserId++,
            username: trimmed,
            fullName: cleanOptional(fullName, 120),
            email: cleanOptional(email, 150),
            passwordHash: hashBase64,
            passwordSalt: saltBase64,
            role: cleanRole,
            isActive: isActive === undefined ? true : Boolean(isActive),
            failedLoginAttempts: 0,
            lockoutUntil: null,
            lastLoginAt: null,
            twoFactorEnabled: false,
            loginAlertsEnabled: true,
            createdAt: new Date().toISOString(),
            updatedAt: null
        };
        store.users.unshift(newUser);
        writeAudit(auth.user.id, auth.user.username, 'ADMIN_CREATE_USER', `Created ${cleanRole} account '${trimmed}' (ID #${newUser.id}).`, ip);
        return res.status(201).json({
            message: `Created '${trimmed}' (${cleanRole}) successfully!`,
            user: toSafeUser(newUser)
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

        const newRole = normalizeRole(role ?? target.role);
        const newActive = isActive === undefined ? target.isActive : Boolean(isActive);

        if (target.id === auth.user.id && (newRole !== 'admin' || !newActive)) {
            return res.status(400).json({ message: 'You cannot demote or disable your own administrator account.' });
        }

        target.fullName = fullName === undefined ? target.fullName : cleanOptional(fullName, 120);
        target.email = cleanEmail;
        target.role = newRole;
        target.isActive = newActive;
        target.updatedAt = new Date().toISOString();

        if (!newActive) {
            store.sessions.forEach(s => { if (s.userId === target.id) s.isRevoked = true; });
        }

        writeAudit(auth.user.id, auth.user.username, 'ADMIN_UPDATE_USER', `Updated '${target.username}' (Role=${newRole}, Active=${newActive}).`, ip);
        return res.status(200).json({ message: `Updated '${target.username}' successfully.`, user: toSafeUser(target) });
    }

    if (req.method === 'PATCH') {
        const target = store.users.find(u => u.id === id);
        if (!target) return res.status(404).json({ message: 'User not found.' });

        if (action === 'unlock') {
            target.failedLoginAttempts = 0;
            target.lockoutUntil = null;
            target.updatedAt = new Date().toISOString();
            writeAudit(auth.user.id, auth.user.username, 'ADMIN_UNLOCK_USER', `Unlocked account '${target.username}'.`, ip);
            return res.status(200).json({ message: `Account '${target.username}' unlocked.` });
        }

        if (action === 'reset-password') {
            const { newPassword } = req.body || {};
            if (!newPassword || String(newPassword).length < 6) {
                return res.status(400).json({ message: 'New password must be at least 6 characters long.' });
            }
            const { hashBase64, saltBase64 } = hashPassword(newPassword);
            target.passwordHash = hashBase64;
            target.passwordSalt = saltBase64;
            target.failedLoginAttempts = 0;
            target.lockoutUntil = null;
            target.updatedAt = new Date().toISOString();
            store.sessions.forEach(s => {
                if (s.userId === target.id && !(target.id === auth.user.id && s.id === auth.session.id)) {
                    s.isRevoked = true;
                }
            });
            writeAudit(auth.user.id, auth.user.username, 'ADMIN_RESET_PASSWORD', `Reset password for '${target.username}'.`, ip);
            return res.status(200).json({ message: `Password reset successfully for '${target.username}'.` });
        }

        return res.status(400).json({ message: 'Unsupported patch action.' });
    }

    if (req.method === 'DELETE') {
        if (id === auth.user.id) {
            return res.status(400).json({ message: 'You cannot delete your own administrator account while signed in.' });
        }
        const idx = store.users.findIndex(u => u.id === id);
        if (idx === -1) return res.status(404).json({ message: 'User not found.' });
        const [removed] = store.users.splice(idx, 1);
        store.sessions.forEach(s => { if (s.userId === removed.id) s.isRevoked = true; });
        writeAudit(auth.user.id, auth.user.username, 'ADMIN_DELETE_USER', `Deleted user '${removed.username}' (ID #${removed.id}).`, ip);
        return res.status(200).json({ message: `Deleted '${removed.username}' successfully.` });
    }

    return res.status(405).json({ message: 'Method Not Allowed' });
};
