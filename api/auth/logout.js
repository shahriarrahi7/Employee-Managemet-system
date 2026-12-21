const {
    hashToken,
    extractToken,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp
} = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });

    const raw = extractToken(req);
    if (!raw) return res.status(200).json({ message: 'Logged out.' });

    const store = getStore();
    const tokenHash = hashToken(raw);
    const session = store.sessions.find(s => s.tokenHash === tokenHash && !s.isRevoked);
    if (session) {
        session.isRevoked = true;
        const user = store.users.find(u => u.id === session.userId);
        const reason = String((req.body && req.body.reason) || 'logout').toLowerCase();
        const action = reason === 'back_forward' ? 'SESSION_REVOKED' : reason === 'timeout' ? 'SESSION_TIMEOUT' : 'LOGOUT';
        writeAudit(session.userId, user?.username, action, `Session ended (${reason}).`, getClientIp(req));
    }

    return res.status(200).json({ message: 'Logged out and session revoked.' });
};
