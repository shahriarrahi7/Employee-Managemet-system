const { authenticate, getStore, setSecurityHeaders, toSafeUser } = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req, true);
    if (!auth) {
        return res.status(401).json({ message: 'Session expired or invalid. Please log in again.' });
    }

    const store = getStore();
    const now = Date.now();
    const activeSessionsCount = store.sessions.filter(
        s => s.userId === auth.user.id && !s.isRevoked && new Date(s.expiresAt).getTime() > now
    ).length;

    return res.status(200).json({
        user: toSafeUser(auth.user),
        session: {
            id: auth.session.id,
            createdAt: auth.session.createdAt,
            expiresAt: auth.session.expiresAt,
            activeSessionsCount
        }
    });
};
