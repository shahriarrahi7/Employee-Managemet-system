const { getStore, setSecurityHeaders, SYSTEM_ROLES, getUserRolesAndPermissions } = require('./_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const store = getStore();
    const now = Date.now();
    const activeSessionsCount = store.sessions.filter(
        s => !s.isRevoked && new Date(s.expiresAt).getTime() > now
    ).length;

    const adminCount = store.users.filter(u =>
        getUserRolesAndPermissions(store, u).roles.includes(SYSTEM_ROLES.SUPER_ADMIN)
    ).length;

    return res.status(200).json({
        status: 'Connected',
        mode: 'cloud-memory',
        platform: 'Hello Buddy EMS (Vercel)',
        database: 'Cloud Memory Store (Ephemeral)',
        warning: 'Data on Vercel serverless memory resets on cold starts. Connect SQL Server / ASP.NET Core backend for permanent persistence.',
        registeredUsersCount: store.users.length,
        employeesCount: store.employees.length,
        adminCount,
        activeSessionsCount
    });
};
