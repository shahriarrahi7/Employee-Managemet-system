const { writeAudit, setSecurityHeaders, getClientIp } = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'POST,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ message: 'Method Not Allowed' });

    const { username } = req.body || {};
    if (!username || !String(username).trim()) {
        return res.status(400).json({ message: 'Please enter your username or email.' });
    }

    writeAudit(null, String(username).trim(), 'PASSWORD_RESET_REQUESTED',
        'Password reset requested from login page.', getClientIp(req));

    return res.status(200).json({
        message: 'If an account matches that username or email, your reset request has been logged for administrator review.'
    });
};
