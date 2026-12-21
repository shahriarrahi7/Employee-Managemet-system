const { authenticate, normalizeRole, getStore, writeAudit, setSecurityHeaders, getClientIp } = require('../../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Authentication required.' });
    if (normalizeRole(auth.user.role) !== 'admin') return res.status(403).json({ message: 'Forbidden.' });

    const store = getStore();
    const now = Date.now();
    const before = store.sessions.length;
    store.sessions = store.sessions.filter(s => !s.isRevoked && new Date(s.expiresAt).getTime() > now);
    const purged = before - store.sessions.length;

    writeAudit(auth.user.id, auth.user.username, 'SESSIONS_CLEANED', `Purged ${purged} expired/revoked session(s).`, getClientIp(req));
    return res.status(200).json({ message: `Cleaned up ${purged} expired/revoked session(s).`, purgedCount: purged });
};
