// Unified Vercel Serverless Function: routes ALL /api/* traffic through ONE shared container
// so health, auth, admin, and EMS endpoints share a single consistent store & session table.
const handleHealth = require('./_health');
const handleAuth = require('./_auth');
const handleAdmin = require('./_admin');
const handleEms = require('./_ems');

module.exports = async (req, res) => {
    const scope = String(req.query?.__scope || '').toLowerCase();

    if (scope === 'health') return handleHealth(req, res);
    if (scope === 'auth') return handleAuth(req, res);
    if (scope === 'admin') return handleAdmin(req, res);
    if (scope === 'ems') return handleEms(req, res);

    // Fallback: parse raw request URL pathname if invoked directly
    const rawPath = String(req.url || '').split('?')[0].toLowerCase().replace(/\/+$/, '');
    if (rawPath === '/api/health') return handleHealth(req, res);
    if (rawPath.startsWith('/api/auth/')) {
        const rest = rawPath.slice('/api/auth/'.length).split('/');
        req.query = { ...req.query, route: rest[0] || '', ...(rest[1] ? { id: rest[1] } : {}) };
        return handleAuth(req, res);
    }
    if (rawPath.startsWith('/api/admin/')) {
        const rest = rawPath.slice('/api/admin/'.length).split('/');
        if (rest[0] === 'sessions' && rest[1] === 'cleanup') {
            req.query = { ...req.query, route: 'cleanup' };
        } else {
            req.query = {
                ...req.query,
                route: rest[0] || 'users',
                ...(rest[1] ? { id: rest[1] } : {}),
                ...(rest[2] ? { action: rest[2] } : {})
            };
        }
        return handleAdmin(req, res);
    }

    return handleEms(req, res);
};
