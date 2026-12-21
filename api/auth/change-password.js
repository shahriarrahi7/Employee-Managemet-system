const {
    authenticate,
    verifyPassword,
    hashPassword,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp
} = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Unauthorized. Please log in again.' });

    const { currentPassword, newPassword, confirmPassword } = req.body || {};
    if (!currentPassword) return res.status(400).json({ message: 'Current password is required.' });
    if (!newPassword || String(newPassword).length < 6) return res.status(400).json({ message: 'New password must be at least 6 characters long.' });
    if (newPassword !== confirmPassword) return res.status(400).json({ message: 'New passwords do not match.' });
    if (currentPassword === newPassword) return res.status(400).json({ message: 'New password must be different from your current password.' });

    if (!verifyPassword(currentPassword, auth.user.passwordHash, auth.user.passwordSalt)) {
        writeAudit(auth.user.id, auth.user.username, 'PASSWORD_CHANGE_FAILED', 'Incorrect current password.', getClientIp(req));
        return res.status(400).json({ message: 'Current password is incorrect.' });
    }

    const { hashBase64, saltBase64 } = hashPassword(newPassword);
    auth.user.passwordHash = hashBase64;
    auth.user.passwordSalt = saltBase64;
    auth.user.updatedAt = new Date().toISOString();

    const store = getStore();
    let revoked = 0;
    store.sessions.forEach(s => {
        if (s.userId === auth.user.id && s.id !== auth.session.id && !s.isRevoked) {
            s.isRevoked = true;
            revoked++;
        }
    });

    writeAudit(auth.user.id, auth.user.username, 'PASSWORD_CHANGED', `Password updated via PBKDF2 SHA-256. Revoked ${revoked} other session(s).`, getClientIp(req));
    return res.status(200).json({ message: 'Password updated successfully!', revokedOtherSessions: revoked });
};
