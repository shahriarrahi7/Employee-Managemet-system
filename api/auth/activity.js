const { authenticate, getStore, setSecurityHeaders } = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Unauthorized. Please log in again.' });

    const store = getStore();
    const logs = store.auditLogs
        .filter(l => l.userId === auth.user.id || (l.username && l.username.toLowerCase() === auth.user.username.toLowerCase()))
        .slice(0, 15);

    return res.status(200).json(logs);
};
