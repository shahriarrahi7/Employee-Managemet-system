const { authenticate, normalizeRole, getStore, setSecurityHeaders } = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Authentication required.' });
    if (normalizeRole(auth.user.role) !== 'admin') return res.status(403).json({ message: 'Forbidden.' });

    const store = getStore();
    return res.status(200).json(store.auditLogs.slice(0, 50));
};
