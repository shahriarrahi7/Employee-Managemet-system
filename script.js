/**
 * =========================================================================
 * Hello Buddy — 3D Flip Login & Registration Portal
 * Secure server-backed authentication (ASP.NET Core + MSSQL / Vercel API)
 * Zero fake localStorage user storage — all saves go straight to the DB.
 * =========================================================================
 */

const isLocalhost = window.location.hostname === 'localhost' ||
                    window.location.hostname === '127.0.0.1' ||
                    window.location.protocol === 'file:';

const API_BASE_URL = isLocalhost
    ? 'http://localhost:5000/api'
    : `${window.location.origin}/api`;

const SESSION_KEYS = {
    token: 'hb_session_token',
    user: 'hb_session_user',
    expiresAt: 'hb_session_expires',
    internalNav: 'hb_internal_nav'
};
const REMEMBER_USER_KEY = 'hb_remembered_user';

// ==========================================
// 1. DOM REFERENCES
// ==========================================
const cardInner = document.getElementById('cardInner');
const showRegisterLink = document.getElementById('showRegister');
const showLoginLink = document.getElementById('showLogin');
const portalBackBtn = document.getElementById('portalBackBtn');
const portalForwardBtn = document.getElementById('portalForwardBtn');
const portalNavStep = document.getElementById('portalNavStep');

const loginForm = document.getElementById('loginForm');
const usernameInput = document.getElementById('username');
const passwordInput = document.getElementById('password');
const rememberInput = document.getElementById('remember');
const loginButton = document.getElementById('loginButton');
const togglePassword = document.getElementById('togglePassword');
const loginMessage = document.getElementById('loginMessage');

const registerForm = document.getElementById('registerForm');
const newFullNameInput = document.getElementById('new-fullname');
const newUsernameInput = document.getElementById('new-username');
const newEmailInput = document.getElementById('new-email');
const newPasswordInput = document.getElementById('new-password');
const confirmPasswordInput = document.getElementById('confirm-password');
const roleSelect = document.getElementById('role');
const registerButton = document.getElementById('registerButton');
const toggleNewPassword = document.getElementById('toggleNewPassword');
const toggleConfirmPassword = document.getElementById('toggleConfirmPassword');
const registerMessage = document.getElementById('registerMessage');
const strengthBar = document.getElementById('registerStrengthBar');
const strengthLabel = document.getElementById('registerStrengthLabel');
const confirmMatchHint = document.getElementById('confirmMatchHint');

const apiStatusPill = document.getElementById('apiStatusPill');
const apiStatusText = document.getElementById('apiStatusText');

const forgotPasswordLink = document.getElementById('forgotPasswordLink');
const forgotModal = document.getElementById('forgotModal');
const closeForgotModal = document.getElementById('closeForgotModal');
const cancelForgotModal = document.getElementById('cancelForgotModal');
const forgotForm = document.getElementById('forgotForm');
const forgotUsername = document.getElementById('forgotUsername');
const forgotMessage = document.getElementById('forgotMessage');
const submitForgotBtn = document.getElementById('submitForgotBtn');

const googleLoginBtn = document.getElementById('googleLoginBtn');
const infoModal = document.getElementById('infoModal');
const closeInfoModal = document.getElementById('closeInfoModal');
const okInfoModal = document.getElementById('okInfoModal');

// ==========================================
// 2. SECURITY: REVOKE ANY ACTIVE SESSION ON LOGIN PAGE
// Returning to index.html (via Back button or direct nav)
// immediately revokes any existing session on the server
// so hitting Forward cannot re-enter a dashboard.
// ==========================================
async function clearExistingSession(reason = 'back_forward') {
    const existingToken = sessionStorage.getItem(SESSION_KEYS.token) || localStorage.getItem('authToken');

    // Wipe all session & legacy auth keys immediately
    Object.values(SESSION_KEYS).forEach(k => sessionStorage.removeItem(k));
    sessionStorage.removeItem('hb_nav_stack');
    sessionStorage.removeItem('hb_nav_index');
    localStorage.removeItem('currentUser');
    localStorage.removeItem('authToken');
    localStorage.removeItem('helloBuddyUsers');

    if (existingToken) {
        try {
            await fetch(`${API_BASE_URL}/auth/logout`, {
                method: 'POST',
                credentials: 'include',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${existingToken}`
                },
                body: JSON.stringify({ reason }),
                keepalive: true
            });
        } catch {
            // Best-effort revocation if backend is offline
        }
        return true;
    }
    return false;
}

function showRedirectReason() {
    const params = new URLSearchParams(window.location.search);
    const reason = params.get('reason');
    if (!reason) return;

    const messages = {
        back_forward: { text: 'For your security, you were signed out when navigating back or forward. Please log in again.', type: 'warning' },
        timeout: { text: 'Your session expired due to inactivity. Please log in again.', type: 'warning' },
        expired: { text: 'Your session is no longer valid. Please sign in again.', type: 'warning' },
        logout: { text: 'You have been signed out safely.', type: 'success' },
        unauthorized: { text: 'Please sign in to access that page.', type: 'error' },
        forbidden: { text: 'Administrator privileges are required to view that page.', type: 'error' }
    };

    const entry = messages[reason];
    if (entry) {
        showMessage('login', entry.text, entry.type);
    }

    // Clean URL without adding a new history entry
    if (window.history && window.history.replaceState) {
        window.history.replaceState({}, document.title, window.location.pathname);
    }
}

async function handleLoginPageInit(fromBfcache = false) {
    const hadSession = await clearExistingSession('back_forward');
    if (passwordInput) passwordInput.value = '';
    if (newPasswordInput) newPasswordInput.value = '';
    if (confirmPasswordInput) confirmPasswordInput.value = '';

    // Restore remembered username ONLY (never password or session)
    const remembered = localStorage.getItem(REMEMBER_USER_KEY);
    if (remembered && usernameInput) {
        usernameInput.value = remembered;
        if (rememberInput) rememberInput.checked = true;
    }

    if (hadSession || fromBfcache) {
        showMessage('login', 'For your security, your previous session was closed. Please sign in again.', 'warning');
    } else {
        showRedirectReason();
    }

    checkBackendHealth();
}

window.addEventListener('DOMContentLoaded', () => handleLoginPageInit(false));
window.addEventListener('pageshow', (event) => {
    if (event.persisted) {
        handleLoginPageInit(true);
    }
});

// ==========================================
// 3. LIVE DATABASE / API HEALTH CHECK
// ==========================================
async function checkBackendHealth() {
    if (!apiStatusPill || !apiStatusText) return;
    apiStatusPill.className = 'api-status-pill status-checking';
    apiStatusText.textContent = 'Checking database...';

    try {
        const res = await fetch(`${API_BASE_URL}/health`, { cache: 'no-store' });
        const data = await res.json().catch(() => null);

        if (res.ok && data) {
            apiStatusPill.className = 'api-status-pill status-connected';
            if (data.mode === 'mssql') {
                apiStatusText.textContent = `SQL Server Connected (${data.database || 'HelloBuddyDB'}) • ${data.registeredUsersCount ?? 0} users`;
            } else if (data.mode === 'supabase-postgres') {
                apiStatusText.textContent = `Supabase PostgreSQL Connected • ${data.registeredUsersCount ?? 0} users`;
            } else {
                apiStatusText.textContent = `Cloud API Active • ${data.registeredUsersCount ?? 0} users`;
            }
        } else {
            apiStatusPill.className = 'api-status-pill status-offline';
            apiStatusText.textContent = (data && data.message) ? 'Database Disconnected' : 'API Error';
        }
    } catch {
        apiStatusPill.className = 'api-status-pill status-offline';
        apiStatusText.textContent = isLocalhost
            ? 'API Offline — run start-backend.bat'
            : 'API Unreachable';
    }
}

// ==========================================
// 4. 3D FLIP ANIMATION CONTROLS
// ==========================================
function updatePortalNavUI(isRegister) {
    if (portalBackBtn) {
        portalBackBtn.disabled = !isRegister;
        portalBackBtn.title = isRegister ? 'Back to Login' : 'Already on Login';
    }
    if (portalForwardBtn) {
        portalForwardBtn.disabled = isRegister;
        portalForwardBtn.title = isRegister ? 'Already on Registration' : 'Forward to Registration';
    }
    if (portalNavStep) {
        portalNavStep.textContent = isRegister ? 'Register' : 'Login';
    }
}

function flipToRegister() {
    clearMessage('login');
    clearMessage('register');
    cardInner?.classList.add('is-flipped');
    updatePortalNavUI(true);
    setTimeout(() => (newFullNameInput || newUsernameInput)?.focus(), 420);
}

function flipToLogin() {
    clearMessage('login');
    clearMessage('register');
    cardInner?.classList.remove('is-flipped');
    updatePortalNavUI(false);
    setTimeout(() => usernameInput?.focus(), 420);
}

portalBackBtn?.addEventListener('click', () => {
    if (cardInner?.classList.contains('is-flipped')) {
        flipToLogin();
    }
});

portalForwardBtn?.addEventListener('click', () => {
    if (!cardInner?.classList.contains('is-flipped')) {
        flipToRegister();
    }
});

updatePortalNavUI(false);

showRegisterLink?.addEventListener('click', (e) => {
    e.preventDefault();
    flipToRegister();
});

showLoginLink?.addEventListener('click', (e) => {
    e.preventDefault();
    flipToLogin();
});

// ==========================================
// 5. PASSWORD TOGGLE & STRENGTH METER
// ==========================================
function setupPasswordToggle(toggleEl, inputEl) {
    if (!toggleEl || !inputEl) return;
    const toggle = () => {
        const isPwd = inputEl.type === 'password';
        inputEl.type = isPwd ? 'text' : 'password';
        toggleEl.classList.toggle('fa-eye', !isPwd);
        toggleEl.classList.toggle('fa-eye-slash', isPwd);
    };
    toggleEl.addEventListener('click', toggle);
    toggleEl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            toggle();
        }
    });
}

setupPasswordToggle(togglePassword, passwordInput);
setupPasswordToggle(toggleNewPassword, newPasswordInput);
setupPasswordToggle(toggleConfirmPassword, confirmPasswordInput);

function evaluatePasswordStrength(pwd) {
    let score = 0;
    if (!pwd) return { score: 0, label: 'Enter password', color: 'transparent', width: '0%' };
    if (pwd.length >= 6) score++;
    if (pwd.length >= 10) score++;
    if (/[A-Z]/.test(pwd) && /[a-z]/.test(pwd)) score++;
    if (/\d/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;

    if (pwd.length < 6 || score <= 1) return { score: 1, label: 'Weak', color: '#ef4444', width: '25%' };
    if (score === 2) return { score: 2, label: 'Fair', color: '#f59e0b', width: '50%' };
    if (score === 3 || score === 4) return { score: 3, label: 'Good', color: '#3b82f6', width: '75%' };
    return { score: 4, label: 'Strong', color: '#10b981', width: '100%' };
}

function updateConfirmMatchHint() {
    if (!confirmMatchHint || !confirmPasswordInput || !newPasswordInput) return;
    const pwd = newPasswordInput.value;
    const conf = confirmPasswordInput.value;
    if (!conf) {
        confirmMatchHint.textContent = '';
        confirmMatchHint.className = 'match-hint';
        return;
    }
    if (pwd === conf) {
        confirmMatchHint.textContent = 'Passwords match';
        confirmMatchHint.className = 'match-hint match-ok';
    } else {
        confirmMatchHint.textContent = 'Passwords do not match';
        confirmMatchHint.className = 'match-hint match-err';
    }
}

newPasswordInput?.addEventListener('input', () => {
    const res = evaluatePasswordStrength(newPasswordInput.value);
    if (strengthBar) {
        strengthBar.style.width = res.width;
        strengthBar.style.backgroundColor = res.color;
    }
    if (strengthLabel) {
        strengthLabel.textContent = res.label;
        strengthLabel.style.color = res.score === 0 ? 'rgba(255,255,255,0.7)' : res.color;
    }
    updateConfirmMatchHint();
});

confirmPasswordInput?.addEventListener('input', updateConfirmMatchHint);

// ==========================================
// 6. MESSAGES & MODALS
// ==========================================
function showMessage(target, text, type = 'error') {
    const banner = target === 'login' ? loginMessage
        : target === 'register' ? registerMessage
        : forgotMessage;
    if (!banner) return;
    banner.textContent = text;
    banner.className = `message-banner ${type}`;
    banner.style.display = 'block';
}

function clearMessage(target) {
    const banner = target === 'login' ? loginMessage
        : target === 'register' ? registerMessage
        : forgotMessage;
    if (!banner) return;
    banner.textContent = '';
    banner.className = 'message-banner';
    banner.style.display = 'none';
}

function openModal(el) {
    if (!el) return;
    el.hidden = false;
    document.body.classList.add('modal-open');
}

function closeModal(el) {
    if (!el) return;
    el.hidden = true;
    document.body.classList.remove('modal-open');
}

forgotPasswordLink?.addEventListener('click', (e) => {
    e.preventDefault();
    clearMessage('forgot');
    if (forgotUsername && usernameInput?.value.trim()) {
        forgotUsername.value = usernameInput.value.trim();
    }
    openModal(forgotModal);
    setTimeout(() => forgotUsername?.focus(), 50);
});

[closeForgotModal, cancelForgotModal].forEach(btn =>
    btn?.addEventListener('click', () => closeModal(forgotModal))
);

googleLoginBtn?.addEventListener('click', () => openModal(infoModal));
[closeInfoModal, okInfoModal].forEach(btn =>
    btn?.addEventListener('click', () => closeModal(infoModal))
);

[forgotModal, infoModal].forEach(backdrop => {
    backdrop?.addEventListener('click', (e) => {
        if (e.target === backdrop) closeModal(backdrop);
    });
});

document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        closeModal(forgotModal);
        closeModal(infoModal);
    }
});

forgotForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearMessage('forgot');
    const id = forgotUsername?.value.trim();
    if (!id) {
        showMessage('forgot', 'Please enter your username or email.', 'error');
        return;
    }

    submitForgotBtn.disabled = true;
    const orig = submitForgotBtn.textContent;
    submitForgotBtn.textContent = 'Submitting...';

    try {
        const res = await fetch(`${API_BASE_URL}/auth/forgot-password`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ usernameOrEmail: id })
        });
        const data = await res.json().catch(() => null);
        if (res.ok) {
            showMessage('forgot', data?.message || 'Reset request submitted.', 'success');
            forgotForm.reset();
        } else {
            showMessage('forgot', data?.message || 'Could not submit request.', 'error');
        }
    } catch {
        showMessage('forgot', 'Cannot reach backend API. Make sure the server is running.', 'error');
    } finally {
        submitForgotBtn.disabled = false;
        submitForgotBtn.textContent = orig;
    }
});

// ==========================================
// 7. REGISTRATION FORM (REAL DATABASE SAVE ONLY)
// ==========================================
registerForm?.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearMessage('register');

    const fullName = newFullNameInput?.value.trim() || '';
    const username = newUsernameInput.value.trim();
    const email = newEmailInput?.value.trim() || '';
    const password = newPasswordInput.value;
    const confirmPassword = confirmPasswordInput.value;
    const selectedRole = (roleSelect?.value || '').trim().toLowerCase() === 'admin' ? 'admin' : 'user';

    if (!username || username.length < 3) {
        showMessage('register', 'Username must be at least 3 characters long.', 'error');
        newUsernameInput.focus();
        return;
    }

    if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
        showMessage('register', 'Please enter a valid email address.', 'error');
        newEmailInput.focus();
        return;
    }

    if (!password || password.length < 6 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
        showMessage('register', 'Password must be at least 6 characters and include a letter and a number.', 'error');
        newPasswordInput.focus();
        return;
    }

    if (password !== confirmPassword) {
        showMessage('register', 'Passwords do not match. Please re-enter.', 'error');
        confirmPasswordInput.focus();
        return;
    }

    registerButton.disabled = true;
    const originalHTML = registerButton.innerHTML;
    registerButton.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Saving to database...';

    try {
        const response = await fetch(`${API_BASE_URL}/auth/register`, {
            method: 'POST',
            credentials: 'include',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            body: JSON.stringify({
                username,
                fullName: fullName || null,
                email: email || null,
                password,
                confirmPassword,
                role: selectedRole
            })
        });

        const data = await response.json().catch(() => null);

        if (response.ok) {
            if (usernameInput) usernameInput.value = username;
            if (passwordInput) passwordInput.value = '';
            registerForm.reset();
            if (strengthBar) { strengthBar.style.width = '0%'; }
            if (strengthLabel) { strengthLabel.textContent = 'Enter password'; strengthLabel.style.color = ''; }
            updateConfirmMatchHint();

            const savedRole = data?.role || (selectedRole === 'admin' ? 'Super Admin' : 'Employee');
            showMessage('register', data?.message || `Account created as ${savedRole}!`, 'success');
            checkBackendHealth();

            setTimeout(() => {
                flipToLogin();
                showMessage(
                    'login',
                    `Account "${username}" registered as ${savedRole}. Enter your password to log in.`,
                    'success'
                );
            }, 900);
        } else {
            const errorMsg = (data && (data.message || data.detail || data.title))
                || 'Registration failed. Account was NOT saved.';
            showMessage('register', errorMsg, 'error');
        }
    } catch {
        showMessage(
            'register',
            isLocalhost
                ? 'Database API is offline (http://localhost:5000). Account was NOT saved. Please start start-backend.bat and try again.'
                : 'Unable to reach the server API. Account was NOT saved. Please try again.',
            'error'
        );
        checkBackendHealth();
    } finally {
        registerButton.disabled = false;
        registerButton.innerHTML = originalHTML;
    }
});

// ==========================================
// 8. LOGIN FORM (SERVER-VERIFIED TOKEN IN sessionStorage)
// ==========================================
loginForm?.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearMessage('login');

    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    const rememberMe = Boolean(rememberInput?.checked);

    if (!username) {
        showMessage('login', 'Please enter your username.', 'error');
        usernameInput.focus();
        return;
    }

    if (!password) {
        showMessage('login', 'Please enter your password.', 'error');
        passwordInput.focus();
        return;
    }

    loginButton.disabled = true;
    const originalHTML = loginButton.innerHTML;
    loginButton.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...';

    try {
        const response = await fetch(`${API_BASE_URL}/auth/login`, {
            method: 'POST',
            credentials: 'include',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            body: JSON.stringify({ username, password, rememberMe })
        });

        const data = await response.json().catch(() => null);

        if (response.ok && data && data.token) {
            // Save ONLY username if "Remember username" is checked (never password/token)
            if (rememberMe) {
                localStorage.setItem(REMEMBER_USER_KEY, data.username || username);
            } else {
                localStorage.removeItem(REMEMBER_USER_KEY);
            }

            const role = data.role || data.user?.role || 'Employee';
            const userPayload = data.user || {
                username: data.username || username,
                role,
                lastLoginAt: new Date().toISOString()
            };

            // Determine role-based dashboard returned by server
            const landingPage = data.dashboard || (
                role === 'Super Admin' ? 'admin.html' :
                (role === 'HR Manager' || role === 'Department Manager') ? 'hr.html' :
                'user.html'
            );
            sessionStorage.setItem(SESSION_KEYS.token, data.token);
            sessionStorage.setItem(SESSION_KEYS.user, JSON.stringify(userPayload));
            if (data.expiresAt) {
                sessionStorage.setItem(SESSION_KEYS.expiresAt, data.expiresAt);
            }
            sessionStorage.setItem(SESSION_KEYS.internalNav, String(Date.now()));
            // Initialize clean in-app Back/Forward navigation stack
            sessionStorage.setItem('hb_nav_stack', JSON.stringify([landingPage]));
            sessionStorage.setItem('hb_nav_index', '0');

            showMessage('login', `Welcome ${userPayload.fullName || username}! Opening ${role} workspace...`, 'success');

            setTimeout(() => {
                // Use replace() so login page isn't kept behind the dashboard in history
                window.location.replace(landingPage);
            }, 450);
        } else {
            const errorMsg = (data && (data.message || data.detail || data.title))
                || 'Invalid username or password.';
            showMessage('login', errorMsg, 'error');
            passwordInput.focus();
            passwordInput.select();
        }
    } catch {
        showMessage(
            'login',
            isLocalhost
                ? 'Cannot reach backend API at http://localhost:5000. Please run start-backend.bat first.'
                : 'Unable to reach the server API. Please try again shortly.',
            'error'
        );
        checkBackendHealth();
    } finally {
        loginButton.disabled = false;
        loginButton.innerHTML = originalHTML;
    }
});
