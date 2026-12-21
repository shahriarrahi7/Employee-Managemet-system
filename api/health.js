const { getStore, setSecurityHeaders } = require('./_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const store = getStore();
    const now = Date.now();
    const activeSessionsCount = store.sessions.filter(
        s => !s.isRevoked && new Date(s.expiresAt).getTime() > now
    ).length;

    return res.status(200).json({
        status: 'Connected',
        mode: 'cloud-memory',
        platform: 'Hello Buddy Cloud (Vercel)',
        database: 'Cloud Memory Store (Ephemeral)',
        warning: 'Data on Vercel serverless memory resets on cold starts. Connect a hosted SQL database for permanent cloud persistence.',
        registeredUsersCount: store.users.length,
        adminCount: store.users.filter(u => u.role === 'admin').length,
        activeSessionsCount
    });
};
