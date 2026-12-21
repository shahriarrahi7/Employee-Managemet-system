const { authenticate, normalizeRole, getStore, setSecurityHeaders } = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Authentication required.' });
    if (normalizeRole(auth.user.role) !== 'admin') return res.status(403).json({ message: 'Forbidden.' });

    const store = getStore();
    const now = Date.now();
    return res.status(200).json({
        server: 'Vercel Serverless',
        database: 'Cloud Memory Store',
        mode: 'cloud-memory',
        totalUsers: store.users.length,
        adminCount: store.users.filter(u => u.role === 'admin').length,
        memberCount: store.users.filter(u => u.role !== 'admin').length,
        activeUsers: store.users.filter(u => u.isActive).length,
        lockedUsers: store.users.filter(u => u.lockoutUntil && new Date(u.lockoutUntil).getTime() > now).length,
        activeSessions: store.sessions.filter(s => !s.isRevoked && new Date(s.expiresAt).getTime() > now).length,
        totalAuditLogs: store.auditLogs.length
    });
};
