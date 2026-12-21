const {
    authenticate,
    isValidEmail,
    cleanOptional,
    writeAudit,
    setSecurityHeaders,
    getClientIp
} = require('../_store');

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'PATCH,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'PATCH') return res.status(405).json({ message: 'Method Not Allowed' });

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Unauthorized. Please log in again.' });

    const { fullName, email, loginAlertsEnabled, twoFactorEnabled } = req.body || {};
    const nextEmail = email === undefined ? auth.user.email : cleanOptional(email, 150);
    if (nextEmail && !isValidEmail(nextEmail)) {
        return res.status(400).json({ message: 'Please enter a valid email address.' });
    }

    if (fullName !== undefined) auth.user.fullName = cleanOptional(fullName, 120);
    if (email !== undefined) auth.user.email = nextEmail;
    if (typeof loginAlertsEnabled === 'boolean') auth.user.loginAlertsEnabled = loginAlertsEnabled;
    if (typeof twoFactorEnabled === 'boolean') auth.user.twoFactorEnabled = twoFactorEnabled;
    auth.user.updatedAt = new Date().toISOString();

    writeAudit(auth.user.id, auth.user.username, 'PREFERENCES_UPDATED',
        `Updated profile/preferences (LoginAlerts=${auth.user.loginAlertsEnabled}, 2FA=${auth.user.twoFactorEnabled}).`, getClientIp(req));

    return res.status(200).json({
        message: 'Profile & preferences saved.',
        fullName: auth.user.fullName,
        email: auth.user.email,
        loginAlertsEnabled: auth.user.loginAlertsEnabled,
        twoFactorEnabled: auth.user.twoFactorEnabled
    });
};
