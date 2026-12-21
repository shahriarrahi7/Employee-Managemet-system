const { authenticate, getStore, writeAudit, setSecurityHeaders, getClientIp } = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Unauthorized. Please log in again.' });

    const store = getStore();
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
        const id = Number(req.query?.id || (req.body && req.body.id));
        const session = store.sessions.find(s => s.id === id && s.userId === auth.user.id);
        if (!session) return res.status(404).json({ message: 'Session not found.' });
        session.isRevoked = true;
        writeAudit(auth.user.id, auth.user.username, 'SESSION_REVOKED', `User revoked session #${id}.`, getClientIp(req));
        return res.status(200).json({ message: 'Session revoked successfully.', revokedCurrent: id === auth.session.id });
    }

    return res.status(405).json({ message: 'Method Not Allowed' });
};
