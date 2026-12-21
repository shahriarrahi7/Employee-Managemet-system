/**
 * =========================================================================
 * Hello Buddy — Dashboard Controller (Admin Console & Member Hub)
 * - Strict server-side Bearer token verification on every load
 * - Browser Back/Forward (bfcache) auto-revocation & redirect
 * - Inactivity auto-logout timer with countdown warning
 * - Full Admin CRUD wired directly to SQL Server / Vercel API
 * =========================================================================
 */

const isLocalEnv = window.location.hostname === 'localhost' ||
                   window.location.hostname === '127.0.0.1' ||
                   window.location.protocol === 'file:';

const API_BASE_URL = isLocalEnv
    ? 'http://localhost:5000/api'
    : `${window.location.origin}/api`;

const SESSION_KEYS = {
    token: 'hb_session_token',
    user: 'hb_session_user',
    expiresAt: 'hb_session_expires',
    internalNav: 'hb_internal_nav'
};

const currentPath = window.location.pathname.toLowerCase();
const isAdminPage = currentPath.endsWith('admin.html') || currentPath.endsWith('/admin');
const isUserPage = currentPath.endsWith('user.html') || currentPath.endsWith('/user');

const IDLE_WARNING_MS = 14 * 60 * 1000; // 14 minutes idle -> warn
const IDLE_LOGOUT_MS = 15 * 60 * 1000;  // 15 minutes idle -> auto-logout

let currentUser = null;
let allLoadedUsers = [];
let currentFilter = 'all';
let idleWarnTimer = null;
let idleLogoutTimer = null;
let countdownInterval = null;
let isRevoking = false;

// ==========================================
// 1. HELPERS: TOKEN, API, TOAST, MODALS
// ==========================================
function getToken() {
    return sessionStorage.getItem(SESSION_KEYS.token);
}

function clearClientSession() {
    Object.values(SESSION_KEYS).forEach(k => sessionStorage.removeItem(k));
    sessionStorage.removeItem('hb_nav_stack');
    sessionStorage.removeItem('hb_nav_index');
    localStorage.removeItem('currentUser');
    localStorage.removeItem('authToken');
    localStorage.removeItem('helloBuddyUsers');
}

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    return String(text).replace(/[&<>"']/g, ch => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    }[ch]));
}

function formatDateTime(iso) {
    if (!iso) return 'Never';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return 'N/A';
    return d.toLocaleString();
}

function formatDate(iso) {
    if (!iso) return 'N/A';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return 'N/A';
    return d.toLocaleDateString();
}

function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    if (!container) return;

    const iconMap = {
        success: 'fa-circle-check',
        error: 'fa-circle-xmark',
        warning: 'fa-triangle-exclamation',
        info: 'fa-circle-info'
    };

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `<i class="fa-solid ${iconMap[type] || 'fa-circle-info'}"></i><span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(16px)';
        toast.style.transition = 'all 0.25s ease';
        setTimeout(() => toast.remove(), 260);
    }, 3600);
}

function showBanner(id, message, type = 'error') {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = message;
    el.className = `message-banner ${type}`;
    el.style.display = 'block';
}

function clearBanner(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = '';
    el.className = 'message-banner';
    el.style.display = 'none';
}

function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = false;
    document.body.classList.add('modal-open');
}

function closeModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = true;
    document.body.classList.remove('modal-open');
}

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

function bindStrengthMeter(inputId, barId, labelId) {
    const input = document.getElementById(inputId);
    const bar = document.getElementById(barId);
    const label = document.getElementById(labelId);
    if (!input || !bar || !label) return;
    input.addEventListener('input', () => {
        const res = evaluatePasswordStrength(input.value);
        bar.style.width = res.width;
        bar.style.backgroundColor = res.color;
        label.textContent = res.label;
        label.style.color = res.score === 0 ? 'rgba(255,255,255,0.72)' : res.color;
    });
}

function generateStrongPassword(length = 14) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*';
    const arr = new Uint32Array(length);
    crypto.getRandomValues(arr);
    let out = '';
    for (let i = 0; i < length; i++) {
        out += chars[arr[i] % chars.length];
    }
    return out;
}

async function apiFetch(path, options = {}) {
    const token = getToken();
    const headers = {
        'Accept': 'application/json',
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
        ...(options.headers || {})
    };

    const res = await fetch(`${API_BASE_URL}${path}`, {
        ...options,
        headers,
        cache: 'no-store'
    });

    if (res.status === 401 && !options.skipAuthRedirect) {
        await revokeAndRedirect('expired');
        throw new Error('Session expired');
    }

    const data = await res.json().catch(() => null);
    return { ok: res.ok, status: res.status, data };
}

// ==========================================
// 2. SECURITY: BACK/FORWARD GUARD & LOGOUT
// ==========================================
function isBackForwardNavigation() {
    try {
        const entries = performance.getEntriesByType('navigation');
        if (entries && entries.length > 0) {
            return entries[0].type === 'back_forward';
        }
        // Legacy fallback
        return performance.navigation && performance.navigation.type === 2;
    } catch {
        return false;
    }
}

async function revokeAndRedirect(reason = 'logout') {
    if (isRevoking) return;
    isRevoking = true;
    document.body.classList.add('auth-checking');

    clearIdleTimers();
    const token = getToken();
    clearClientSession();

    if (token) {
        try {
            await fetch(`${API_BASE_URL}/auth/logout`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${token}`
                },
                body: JSON.stringify({ reason }),
                keepalive: true
            });
        } catch {
            // Best effort
        }
    }

    window.location.replace(`index.html?reason=${encodeURIComponent(reason)}`);
}

// Immediately revoke if restored from browser bfcache (Back/Forward)
window.addEventListener('pageshow', (event) => {
    if (event.persisted || isBackForwardNavigation()) {
        revokeAndRedirect('back_forward');
    }
});

// Re-verify session when returning to a hidden tab
document.addEventListener('visibilitychange', async () => {
    if (document.visibilityState === 'visible' && currentUser && !isRevoking) {
        try {
            const token = getToken();
            if (!token) {
                await revokeAndRedirect('expired');
                return;
            }
            const res = await fetch(`${API_BASE_URL}/auth/me`, {
                headers: { 'Authorization': `Bearer ${token}` },
                cache: 'no-store'
            });
            if (!res.ok) {
                await revokeAndRedirect('expired');
            }
        } catch {
            // Do not kick out on brief network blip
        }
    }
});

// In-App Back & Forward Navigation Stack (safe navigation without dropping session)
const NAV_STACK_KEY = 'hb_nav_stack';
const NAV_INDEX_KEY = 'hb_nav_index';

function getCurrentPageFile() {
    return isAdminPage ? 'admin.html' : isUserPage ? 'user.html' : 'index.html';
}

function getNavStack() {
    try {
        const raw = JSON.parse(sessionStorage.getItem(NAV_STACK_KEY) || '[]');
        if (Array.isArray(raw) && raw.length > 0) return raw;
    } catch { }
    return [getCurrentPageFile()];
}

function getNavIndex(stack) {
    const parsed = parseInt(sessionStorage.getItem(NAV_INDEX_KEY) || '0', 10);
    if (Number.isNaN(parsed) || parsed < 0) return 0;
    return Math.min(parsed, stack.length - 1);
}

function saveNavState(stack, index) {
    sessionStorage.setItem(NAV_STACK_KEY, JSON.stringify(stack));
    sessionStorage.setItem(NAV_INDEX_KEY, String(index));
}

function navigateToInAppPage(targetPage) {
    const stack = getNavStack();
    const idx = getNavIndex(stack);
    if (stack[idx] !== targetPage) {
        const nextStack = stack.slice(0, idx + 1);
        nextStack.push(targetPage);
        saveNavState(nextStack, nextStack.length - 1);
    }
    sessionStorage.setItem(SESSION_KEYS.internalNav, String(Date.now()));
    window.location.href = targetPage;
}

function initInAppHistoryNav() {
    const backBtn = document.getElementById('navBackBtn');
    const forwardBtn = document.getElementById('navForwardBtn');
    const current = getCurrentPageFile();
    let stack = getNavStack();
    let idx = getNavIndex(stack);

    // Ensure current page matches current stack slot
    if (stack[idx] !== current) {
        stack = stack.slice(0, idx + 1);
        stack.push(current);
        idx = stack.length - 1;
        saveNavState(stack, idx);
    }

    const canGoBack = idx > 0;
    const canGoForward = idx < stack.length - 1;

    if (backBtn) {
        backBtn.disabled = false;
        backBtn.title = canGoBack
            ? `Back to ${stack[idx - 1] === 'admin.html' ? 'Admin Console' : 'Member Portal'}`
            : 'Back to Login (Sign Out)';
        backBtn.addEventListener('click', () => {
            const s = getNavStack();
            const i = getNavIndex(s);
            if (i > 0) {
                saveNavState(s, i - 1);
                sessionStorage.setItem(SESSION_KEYS.internalNav, String(Date.now()));
                window.location.href = s[i - 1];
            } else {
                openModal('logoutModal');
            }
        });
    }

    if (forwardBtn) {
        forwardBtn.disabled = !canGoForward;
        forwardBtn.title = canGoForward
            ? `Forward to ${stack[idx + 1] === 'admin.html' ? 'Admin Console' : 'Member Portal'}`
            : 'No forward page available';
        forwardBtn.addEventListener('click', () => {
            const s = getNavStack();
            const i = getNavIndex(s);
            if (i < s.length - 1) {
                saveNavState(s, i + 1);
                sessionStorage.setItem(SESSION_KEYS.internalNav, String(Date.now()));
                window.location.href = s[i + 1];
            }
        });
    }
}

// Mark intentional internal link clicks (User View <-> Admin Panel)
document.getElementById('navUserSwitch')?.addEventListener('click', (e) => {
    e.preventDefault();
    navigateToInAppPage('user.html');
});
document.getElementById('navAdminSwitch')?.addEventListener('click', (e) => {
    e.preventDefault();
    navigateToInAppPage('admin.html');
});

// ==========================================
// 3. INACTIVITY AUTO-LOGOUT TIMER
// ==========================================
function clearIdleTimers() {
    clearTimeout(idleWarnTimer);
    clearTimeout(idleLogoutTimer);
    clearInterval(countdownInterval);
}

function resetIdleTimers() {
    if (!currentUser || isRevoking) return;
    clearIdleTimers();
    closeModal('timeoutModal');

    idleWarnTimer = setTimeout(() => {
        let secs = Math.round((IDLE_LOGOUT_MS - IDLE_WARNING_MS) / 1000);
        const cdEl = document.getElementById('timeoutCountdown');
        if (cdEl) cdEl.textContent = String(secs);
        openModal('timeoutModal');

        countdownInterval = setInterval(() => {
            secs = Math.max(0, secs - 1);
            if (cdEl) cdEl.textContent = String(secs);
        }, 1000);
    }, IDLE_WARNING_MS);

    idleLogoutTimer = setTimeout(() => {
        revokeAndRedirect('timeout');
    }, IDLE_LOGOUT_MS);
}

function initIdleTracking() {
    ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(evt => {
        document.addEventListener(evt, () => {
            const modal = document.getElementById('timeoutModal');
            if (modal && modal.hidden) {
                resetIdleTimers();
            }
        }, { passive: true });
    });

    document.getElementById('stayLoggedInBtn')?.addEventListener('click', async () => {
        resetIdleTimers();
        try {
            await apiFetch('/auth/me');
            showToast('Session extended.', 'success');
        } catch {
            // handled by apiFetch
        }
    });

    document.getElementById('timeoutLogoutNowBtn')?.addEventListener('click', () => {
        revokeAndRedirect('logout');
    });

    resetIdleTimers();
}

// ==========================================
// 4. GLOBAL MODAL & LOGOUT BINDINGS
// ==========================================
function bindCommonUI() {
    document.querySelectorAll('[data-close]').forEach(btn => {
        btn.addEventListener('click', () => closeModal(btn.getAttribute('data-close')));
    });

    document.querySelectorAll('.modal-backdrop').forEach(backdrop => {
        backdrop.addEventListener('click', (e) => {
            if (e.target === backdrop && backdrop.id !== 'timeoutModal') {
                closeModal(backdrop.id);
            }
        });
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal-backdrop:not([hidden])').forEach(m => {
                if (m.id !== 'timeoutModal') m.hidden = true;
            });
            document.body.classList.remove('modal-open');
        }
    });

    document.querySelectorAll('[data-toggle-input]').forEach(btn => {
        btn.addEventListener('click', () => {
            const target = document.getElementById(btn.getAttribute('data-toggle-input'));
            const icon = btn.querySelector('i');
            if (!target) return;
            const show = target.type === 'password';
            target.type = show ? 'text' : 'password';
            if (icon) {
                icon.classList.toggle('fa-eye', !show);
                icon.classList.toggle('fa-eye-slash', show);
            }
        });
    });

    const openLogout = () => openModal('logoutModal');
    document.getElementById('logoutBtn')?.addEventListener('click', openLogout);
    document.getElementById('bottomLogoutBtn')?.addEventListener('click', openLogout);
    document.getElementById('confirmLogoutBtn')?.addEventListener('click', () => revokeAndRedirect('logout'));
}

// ==========================================
// 5. BOOTSTRAP: VERIFY SESSION ON SERVER FIRST
// ==========================================
async function bootstrapDashboard() {
    bindCommonUI();

    // Immediately kick out if entered via browser Back/Forward
    if (isBackForwardNavigation()) {
        await revokeAndRedirect('back_forward');
        return;
    }

    const token = getToken();
    if (!token) {
        window.location.replace('index.html?reason=unauthorized');
        return;
    }

    try {
        const { ok, data } = await apiFetch('/auth/me');
        if (!ok || !data || !data.user) {
            await revokeAndRedirect('expired');
            return;
        }

        currentUser = data.user;
        sessionStorage.setItem(SESSION_KEYS.user, JSON.stringify(currentUser));
        if (data.session?.expiresAt) {
            sessionStorage.setItem(SESSION_KEYS.expiresAt, data.session.expiresAt);
        }

        const role = (currentUser.role || 'user').toLowerCase();
        if (isAdminPage && role !== 'admin') {
            window.location.replace('user.html?reason=forbidden');
            return;
        }

        // Reveal page only AFTER server verified auth & role
        document.body.classList.remove('auth-checking');
        populateHeaderAndIdentity(currentUser);
        initInAppHistoryNav();
        initIdleTracking();

        const params = new URLSearchParams(window.location.search);
        if (params.get('reason') === 'forbidden') {
            showToast('Access denied: Administrator privileges are required for the Admin Console.', 'error');
            window.history.replaceState({}, document.title, window.location.pathname);
        }

        if (isAdminPage) {
            initAdminConsole();
        } else if (isUserPage) {
            initUserHub();
        }
    } catch {
        // Error already triggered redirect if 401
        if (!isRevoking) {
            document.body.classList.remove('auth-checking');
            showToast('Cannot reach backend API. Please ensure start-backend.bat is running.', 'error');
        }
    }
}

function populateHeaderAndIdentity(user) {
    const display = user.fullName || user.username || 'Member';
    const role = (user.role || 'user').toLowerCase();

    const set = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.textContent = val;
    };

    set('navUsername', user.username);
    set('adminGreetingName', display);
    set('userGreetingName', display);
    set('infoUsername', user.username);
    set('infoRole', role === 'admin' ? 'Administrator' : 'Standard Member');
    set('infoLoginTime', formatDateTime(user.lastLoginAt));
    set('cardMemberName', display);
    set('cardMemberId', `HB-${new Date(user.createdAt || Date.now()).getFullYear()}-${String(user.id || 1).padStart(4, '0')}`);
    set('cardTierLabel', role === 'admin' ? 'Administrator' : 'Standard Member');
    set('cardMemberSince', formatDate(user.createdAt));

    const navAdminSwitch = document.getElementById('navAdminSwitch');
    if (navAdminSwitch && role === 'admin') {
        navAdminSwitch.style.display = 'inline-flex';
    }

    const userNavRoleBadge = document.getElementById('userNavRoleBadge');
    if (userNavRoleBadge && role === 'admin') {
        userNavRoleBadge.className = 'role-badge admin-badge';
        userNavRoleBadge.innerHTML = '<i class="fa-solid fa-crown"></i> Admin';
    }
}

// ==========================================
// 6. ADMIN CONSOLE (REAL DATABASE CRUD)
// ==========================================
function initAdminConsole() {
    bindStrengthMeter('addPassword', 'addPwdStrengthBar', 'addPwdStrengthLabel');

    document.getElementById('adminUserSearch')?.addEventListener('input', filterAndRenderUsers);

    const chips = document.querySelectorAll('.filter-chip');
    chips.forEach(chip => {
        chip.addEventListener('click', () => {
            chips.forEach(c => c.classList.remove('active'));
            chip.classList.add('active');
            currentFilter = chip.getAttribute('data-filter') || 'all';
            filterAndRenderUsers();
        });
    });

    document.getElementById('refreshBtn')?.addEventListener('click', () => loadAllAdminData(true));
    document.getElementById('refreshLogsBtn')?.addEventListener('click', loadAuditLogs);
    document.getElementById('btnLockNotice')?.addEventListener('click', () => loadAllAdminData(true));

    // Add User Modal
    document.getElementById('addUserBtn')?.addEventListener('click', () => {
        clearBanner('addUserMessage');
        document.getElementById('addUserForm')?.reset();
        document.getElementById('addIsActive').checked = true;
        document.getElementById('addPwdStrengthBar').style.width = '0%';
        document.getElementById('addPwdStrengthLabel').textContent = 'Enter password';
        openModal('addUserModal');
        setTimeout(() => document.getElementById('addUsername')?.focus(), 60);
    });

    document.getElementById('genAddPwdBtn')?.addEventListener('click', () => {
        const pwd = generateStrongPassword();
        const input = document.getElementById('addPassword');
        if (input) {
            input.type = 'text';
            input.value = pwd;
            input.dispatchEvent(new Event('input'));
        }
        showToast('Strong password generated — copy it before saving.', 'info');
    });

    document.getElementById('addUserForm')?.addEventListener('submit', handleAddUserSubmit);

    // Edit User Form
    document.getElementById('editUserForm')?.addEventListener('submit', handleEditUserSubmit);

    // Reset Password Form
    document.getElementById('genResetPwdBtn')?.addEventListener('click', () => {
        const pwd = generateStrongPassword();
        const input = document.getElementById('resetNewPassword');
        if (input) {
            input.type = 'text';
            input.value = pwd;
        }
    });
    document.getElementById('resetPwdForm')?.addEventListener('submit', handleResetPasswordSubmit);

    // Delete Confirm
    document.getElementById('confirmDeleteUserBtn')?.addEventListener('click', handleDeleteUserConfirm);

    // Export CSV (safe from formula injection)
    document.getElementById('exportCsvBtn')?.addEventListener('click', exportUsersCsv);

    // Export JSON Security Snapshot
    document.getElementById('btnExportJson')?.addEventListener('click', () => {
        const payload = {
            exportedAt: new Date().toISOString(),
            exportedBy: currentUser.username,
            userCount: allLoadedUsers.length,
            users: allLoadedUsers
        };
        downloadFile(
            JSON.stringify(payload, null, 2),
            `hellobuddy_snapshot_${Date.now()}.json`,
            'application/json'
        );
        showToast('Security snapshot exported as JSON.', 'success');
    });

    // Real Cleanup Expired Sessions
    document.getElementById('btnClearSessions')?.addEventListener('click', async () => {
        try {
            const { ok, data } = await apiFetch('/admin/sessions/cleanup', { method: 'POST' });
            if (ok) {
                showToast(data?.message || 'Expired sessions cleaned.', 'success');
                await loadAllAdminData(false);
            } else {
                showToast(data?.message || 'Could not clean sessions.', 'error');
            }
        } catch {
            showToast('Network error cleaning sessions.', 'error');
        }
    });

    // Delegated table row actions
    document.getElementById('userTableBody')?.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-action]');
        if (!btn) return;
        const id = Number(btn.getAttribute('data-id'));
        const action = btn.getAttribute('data-action');
        const user = allLoadedUsers.find(u => u.id === id);
        if (!user) return;

        if (action === 'edit') openEditModal(user);
        else if (action === 'reset') openResetPwdModal(user);
        else if (action === 'unlock') handleUnlockUser(user);
        else if (action === 'delete') openDeleteModal(user);
    });

    loadAllAdminData(false);
}

async function loadAllAdminData(showFeedback = false) {
    await Promise.all([loadAdminUsers(), loadAdminStats(), loadAuditLogs()]);
    if (showFeedback) {
        showToast('Dashboard synchronized with database.', 'success');
    }
}

async function loadAdminUsers() {
    const tbody = document.getElementById('userTableBody');
    try {
        const { ok, data } = await apiFetch('/admin/users');
        if (!ok || !Array.isArray(data)) {
            if (tbody) {
                tbody.innerHTML = `<tr><td colspan="6" class="table-loading" style="color:#fca5a5;">${escapeHtml(data?.message || 'Failed to load users from database.')}</td></tr>`;
            }
            return;
        }
        allLoadedUsers = data;
        filterAndRenderUsers();
    } catch {
        if (tbody) {
            tbody.innerHTML = `<tr><td colspan="6" class="table-loading" style="color:#fca5a5;">Cannot reach backend API. Ensure start-backend.bat is running.</td></tr>`;
        }
    }
}

async function loadAdminStats() {
    try {
        const { ok, data } = await apiFetch('/admin/stats');
        if (!ok || !data) return;

        document.getElementById('statTotalUsers').textContent = data.totalUsers ?? 0;
        document.getElementById('statRoleBreakdown').textContent = `${data.adminCount ?? 0} admin(s) • ${data.memberCount ?? 0} member(s)`;
        document.getElementById('statDbName').textContent = data.database || 'Database';
        document.getElementById('statDbServer').textContent = data.mode === 'mssql'
            ? `SQL Server (${data.server || 'localhost'})`
            : 'Cloud Memory Store (Ephemeral)';
        document.getElementById('statActiveSessions').textContent = data.activeSessions ?? 0;
        document.getElementById('statLockedUsers').textContent = `${data.lockedUsers ?? 0} locked`;
    } catch {
        // non-fatal
    }
}

async function loadAuditLogs() {
    const terminal = document.getElementById('adminTerminalLogs');
    if (!terminal) return;

    try {
        const { ok, data } = await apiFetch('/admin/audit-logs');
        if (!ok || !Array.isArray(data)) {
            terminal.innerHTML = `<div class="log-entry"><span class="log-warn">Could not load audit logs.</span></div>`;
            return;
        }

        if (data.length === 0) {
            terminal.innerHTML = `<div class="log-entry">No audit events recorded yet.</div>`;
            return;
        }

        terminal.innerHTML = data.map(log => {
            const action = String(log.action || 'EVENT');
            const isGood = action.includes('SUCCESS') || action.includes('CREATE') || action.includes('REGISTER') || action.includes('CLEANED') || action.includes('UNLOCK');
            const isWarn = action.includes('FAILED') || action.includes('LOCKED') || action.includes('BLOCKED') || action.includes('REVOKED') || action.includes('DELETE');
            const cls = isWarn ? 'log-warn' : isGood ? 'log-success' : '';
            return `
                <div class="log-entry">
                    <span class="log-time">[${escapeHtml(formatDateTime(log.createdAt))}]</span>
                    <span class="log-tag">[${escapeHtml(action)}]</span>
                    <span class="${cls}">${escapeHtml(log.username || 'system')}: ${escapeHtml(log.details || '')}</span>
                </div>
            `;
        }).join('');
    } catch {
        terminal.innerHTML = `<div class="log-entry"><span class="log-warn">Offline — cannot fetch audit stream.</span></div>`;
    }
}

function filterAndRenderUsers() {
    const query = (document.getElementById('adminUserSearch')?.value || '').toLowerCase().trim();

    const filtered = allLoadedUsers.filter(u => {
        const role = (u.role || 'user').toLowerCase();
        const isLocked = Boolean(u.isLocked);
        const isActive = u.isActive !== false;

        let matchesChip = true;
        if (currentFilter === 'admin') matchesChip = role === 'admin';
        else if (currentFilter === 'user') matchesChip = role !== 'admin';
        else if (currentFilter === 'active') matchesChip = isActive && !isLocked;
        else if (currentFilter === 'attention') matchesChip = !isActive || isLocked;

        const matchesQuery = !query
            || (u.username || '').toLowerCase().includes(query)
            || (u.fullName || '').toLowerCase().includes(query)
            || (u.email || '').toLowerCase().includes(query)
            || role.includes(query);

        return matchesChip && matchesQuery;
    });

    const counter = document.getElementById('recordCounter');
    if (counter) counter.textContent = `${filtered.length} of ${allLoadedUsers.length} shown`;

    renderUserTable(filtered);
}

function renderUserTable(users) {
    const tbody = document.getElementById('userTableBody');
    if (!tbody) return;

    if (users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="table-loading">No matching accounts found in database.</td></tr>`;
        return;
    }

    tbody.innerHTML = users.map(u => {
        const role = (u.role || 'user').toLowerCase();
        const isSelf = currentUser && u.id === currentUser.id;
        const badgeClass = role === 'admin' ? 'admin-badge' : 'user-badge';
        const roleIcon = role === 'admin' ? 'fa-crown' : 'fa-user';

        let statusHtml = '<span class="status-pill pill-active"><i class="fa-solid fa-circle"></i> Active</span>';
        if (u.isActive === false) {
            statusHtml = '<span class="status-pill pill-disabled"><i class="fa-solid fa-ban"></i> Disabled</span>';
        } else if (u.isLocked) {
            statusHtml = '<span class="status-pill pill-locked"><i class="fa-solid fa-lock"></i> Locked</span>';
        }

        const unlockBtn = u.isLocked
            ? `<button type="button" class="row-btn row-btn-warn" data-action="unlock" data-id="${u.id}" title="Unlock account"><i class="fa-solid fa-lock-open"></i></button>`
            : '';

        const deleteBtn = isSelf
            ? `<button type="button" class="row-btn row-btn-disabled" disabled title="Cannot delete your own active account"><i class="fa-solid fa-trash"></i></button>`
            : `<button type="button" class="row-btn row-btn-danger" data-action="delete" data-id="${u.id}" title="Delete account"><i class="fa-solid fa-trash"></i></button>`;

        return `
            <tr>
                <td><strong>#${u.id}</strong></td>
                <td>
                    <div class="user-cell-name">
                        <strong>${escapeHtml(u.username)}</strong>
                        ${isSelf ? '<span class="you-tag">YOU</span>' : ''}
                    </div>
                    <div class="user-cell-meta">
                        ${escapeHtml(u.fullName || '')}${u.fullName && u.email ? ' • ' : ''}${escapeHtml(u.email || '')}
                    </div>
                </td>
                <td>
                    <span class="role-badge ${badgeClass}">
                        <i class="fa-solid ${roleIcon}"></i> ${escapeHtml(role)}
                    </span>
                </td>
                <td>
                    <div class="activity-cell">
                        <span>Created: ${escapeHtml(formatDate(u.createdAt))}</span>
                        <span class="user-cell-meta">Last login: ${escapeHtml(formatDateTime(u.lastLoginAt))}</span>
                    </div>
                </td>
                <td>${statusHtml}</td>
                <td class="col-actions">
                    <div class="row-actions">
                        <button type="button" class="row-btn" data-action="edit" data-id="${u.id}" title="Edit user"><i class="fa-solid fa-pen"></i></button>
                        <button type="button" class="row-btn" data-action="reset" data-id="${u.id}" title="Reset password"><i class="fa-solid fa-key"></i></button>
                        ${unlockBtn}
                        ${deleteBtn}
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

async function handleAddUserSubmit(e) {
    e.preventDefault();
    clearBanner('addUserMessage');

    const fullName = document.getElementById('addFullName').value.trim();
    const username = document.getElementById('addUsername').value.trim();
    const email = document.getElementById('addEmail').value.trim();
    const role = document.getElementById('addRole').value;
    const password = document.getElementById('addPassword').value;
    const isActive = document.getElementById('addIsActive').checked;

    if (!username || username.length < 3) {
        showBanner('addUserMessage', 'Username must be at least 3 characters.', 'error');
        return;
    }
    if (!password || password.length < 6) {
        showBanner('addUserMessage', 'Password must be at least 6 characters.', 'error');
        return;
    }

    const submitBtn = document.getElementById('addUserSubmitBtn');
    submitBtn.disabled = true;
    const orig = submitBtn.innerHTML;
    submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Saving...';

    try {
        const { ok, data } = await apiFetch('/admin/users', {
            method: 'POST',
            body: JSON.stringify({
                username,
                fullName: fullName || null,
                email: email || null,
                password,
                confirmPassword: password,
                role,
                isActive
            })
        });

        if (ok) {
            closeModal('addUserModal');
            showToast(data?.message || `Saved '${username}' to database!`, 'success');
            await loadAllAdminData(false);
        } else {
            showBanner('addUserMessage', data?.message || 'Failed to save user to database.', 'error');
        }
    } catch {
        showBanner('addUserMessage', 'Could not reach backend API. User was NOT saved.', 'error');
    } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = orig;
    }
}

function openEditModal(user) {
    clearBanner('editUserMessage');
    document.getElementById('editUserId').value = user.id;
    document.getElementById('editUsernameDisplay').value = user.username;
    document.getElementById('editFullName').value = user.fullName || '';
    document.getElementById('editEmail').value = user.email || '';
    document.getElementById('editRole').value = (user.role || 'user').toLowerCase();
    document.getElementById('editIsActive').checked = user.isActive !== false;
    openModal('editUserModal');
}

async function handleEditUserSubmit(e) {
    e.preventDefault();
    clearBanner('editUserMessage');

    const id = Number(document.getElementById('editUserId').value);
    const fullName = document.getElementById('editFullName').value.trim();
    const email = document.getElementById('editEmail').value.trim();
    const role = document.getElementById('editRole').value;
    const isActive = document.getElementById('editIsActive').checked;

    const btn = document.getElementById('editUserSubmitBtn');
    btn.disabled = true;
    try {
        const { ok, data } = await apiFetch(`/admin/users/${id}`, {
            method: 'PUT',
            body: JSON.stringify({ fullName: fullName || null, email: email || null, role, isActive })
        });
        if (ok) {
            closeModal('editUserModal');
            showToast(data?.message || 'Account updated.', 'success');
            await loadAllAdminData(false);
        } else {
            showBanner('editUserMessage', data?.message || 'Could not update account.', 'error');
        }
    } catch {
        showBanner('editUserMessage', 'Network error updating account.', 'error');
    } finally {
        btn.disabled = false;
    }
}

function openResetPwdModal(user) {
    clearBanner('resetPwdMessage');
    document.getElementById('resetPwdUserId').value = user.id;
    document.getElementById('resetPwdUsername').textContent = user.username;
    document.getElementById('resetNewPassword').value = '';
    document.getElementById('resetNewPassword').type = 'password';
    openModal('resetPwdModal');
}

async function handleResetPasswordSubmit(e) {
    e.preventDefault();
    clearBanner('resetPwdMessage');
    const id = Number(document.getElementById('resetPwdUserId').value);
    const newPassword = document.getElementById('resetNewPassword').value;

    if (!newPassword || newPassword.length < 6) {
        showBanner('resetPwdMessage', 'Password must be at least 6 characters.', 'error');
        return;
    }

    const btn = document.getElementById('resetPwdSubmitBtn');
    btn.disabled = true;
    try {
        const { ok, data } = await apiFetch(`/admin/users/${id}/reset-password`, {
            method: 'PATCH',
            body: JSON.stringify({ newPassword })
        });
        if (ok) {
            closeModal('resetPwdModal');
            showToast(data?.message || 'Password reset successfully.', 'success');
            await loadAllAdminData(false);
        } else {
            showBanner('resetPwdMessage', data?.message || 'Could not reset password.', 'error');
        }
    } catch {
        showBanner('resetPwdMessage', 'Network error resetting password.', 'error');
    } finally {
        btn.disabled = false;
    }
}

async function handleUnlockUser(user) {
    try {
        const { ok, data } = await apiFetch(`/admin/users/${user.id}/unlock`, { method: 'PATCH' });
        if (ok) {
            showToast(data?.message || `Unlocked ${user.username}.`, 'success');
            await loadAllAdminData(false);
        } else {
            showToast(data?.message || 'Could not unlock account.', 'error');
        }
    } catch {
        showToast('Network error unlocking account.', 'error');
    }
}

function openDeleteModal(user) {
    document.getElementById('deleteUserId').value = user.id;
    document.getElementById('deleteUserName').textContent = user.username;
    openModal('deleteUserModal');
}

async function handleDeleteUserConfirm() {
    const id = Number(document.getElementById('deleteUserId').value);
    const btn = document.getElementById('confirmDeleteUserBtn');
    btn.disabled = true;
    try {
        const { ok, data } = await apiFetch(`/admin/users/${id}`, { method: 'DELETE' });
        if (ok) {
            closeModal('deleteUserModal');
            showToast(data?.message || 'Account deleted from database.', 'success');
            await loadAllAdminData(false);
        } else {
            showToast(data?.message || 'Could not delete account.', 'error');
        }
    } catch {
        showToast('Network error deleting account.', 'error');
    } finally {
        btn.disabled = false;
    }
}

function csvCell(val) {
    let s = String(val ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
}

function exportUsersCsv() {
    const rows = [
        ['ID', 'Username', 'Full Name', 'Email', 'Role', 'Active', 'Locked', 'Last Login', 'Created Date'],
        ...allLoadedUsers.map(u => [
            u.id,
            u.username,
            u.fullName || '',
            u.email || '',
            u.role,
            u.isActive !== false ? 'Yes' : 'No',
            u.isLocked ? 'Yes' : 'No',
            u.lastLoginAt || '',
            u.createdAt || ''
        ])
    ];
    const csv = rows.map(r => r.map(csvCell).join(',')).join('\n');
    downloadFile(csv, `hellobuddy_users_${Date.now()}.csv`, 'text/csv;charset=utf-8;');
    showToast('Exported database records to CSV.', 'success');
}

function downloadFile(content, filename, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// ==========================================
// 7. USER HUB (REAL PROFILE, SESSIONS, PASSWORD)
// ==========================================
function initUserHub() {
    bindStrengthMeter('userNewPwd', 'userPwdStrengthBar', 'userPwdStrengthLabel');

    // Fill profile inputs
    document.getElementById('profileFullName').value = currentUser.fullName || '';
    document.getElementById('profileEmail').value = currentUser.email || '';

    const prefLoginAlerts = document.getElementById('prefLoginAlerts');
    const pref2FA = document.getElementById('pref2FA');
    if (prefLoginAlerts) prefLoginAlerts.checked = currentUser.loginAlertsEnabled !== false;
    if (pref2FA) pref2FA.checked = Boolean(currentUser.twoFactorEnabled);

    document.getElementById('userProfileForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearBanner('profileMsg');
        const fullName = document.getElementById('profileFullName').value.trim();
        const email = document.getElementById('profileEmail').value.trim();

        const btn = document.getElementById('saveProfileBtn');
        btn.disabled = true;
        try {
            const { ok, data } = await apiFetch('/auth/preferences', {
                method: 'PATCH',
                body: JSON.stringify({ fullName, email })
            });
            if (ok) {
                currentUser.fullName = data.fullName;
                currentUser.email = data.email;
                populateHeaderAndIdentity(currentUser);
                showBanner('profileMsg', 'Profile saved to database!', 'success');
                showToast('Profile updated.', 'success');
                loadUserActivity();
            } else {
                showBanner('profileMsg', data?.message || 'Could not save profile.', 'error');
            }
        } catch {
            showBanner('profileMsg', 'Network error saving profile.', 'error');
        } finally {
            btn.disabled = false;
        }
    });

    const savePrefToggle = async (field, value, label) => {
        try {
            const { ok, data } = await apiFetch('/auth/preferences', {
                method: 'PATCH',
                body: JSON.stringify({ [field]: value })
            });
            if (ok) {
                currentUser[field] = value;
                showToast(`${label} ${value ? 'enabled' : 'disabled'}.`, 'success');
                loadUserActivity();
            } else {
                showToast(data?.message || 'Failed to update preference.', 'error');
            }
        } catch {
            showToast('Network error saving preference.', 'error');
        }
    };

    prefLoginAlerts?.addEventListener('change', () =>
        savePrefToggle('loginAlertsEnabled', prefLoginAlerts.checked, 'Login alerts')
    );
    pref2FA?.addEventListener('change', () =>
        savePrefToggle('twoFactorEnabled', pref2FA.checked, '2FA preference')
    );

    // Real password change
    document.getElementById('userPasswordForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearBanner('pwdChangeMsg');

        const currentPassword = document.getElementById('userCurrentPwd').value;
        const newPassword = document.getElementById('userNewPwd').value;
        const confirmPassword = document.getElementById('userConfirmPwd').value;

        if (newPassword.length < 6) {
            showBanner('pwdChangeMsg', 'New password must be at least 6 characters.', 'error');
            return;
        }
        if (newPassword !== confirmPassword) {
            showBanner('pwdChangeMsg', 'New passwords do not match.', 'error');
            return;
        }

        const btn = document.getElementById('btnSavePassword');
        btn.disabled = true;
        try {
            const { ok, data } = await apiFetch('/auth/change-password', {
                method: 'POST',
                body: JSON.stringify({ currentPassword, newPassword, confirmPassword })
            });
            if (ok) {
                showBanner('pwdChangeMsg', data?.message || 'Password updated!', 'success');
                showToast('Password updated and other sessions revoked.', 'success');
                document.getElementById('userPasswordForm').reset();
                document.getElementById('userPwdStrengthBar').style.width = '0%';
                document.getElementById('userPwdStrengthLabel').textContent = 'Enter password';
                loadUserSessions();
                loadUserActivity();
            } else {
                showBanner('pwdChangeMsg', data?.message || 'Could not update password.', 'error');
            }
        } catch {
            showBanner('pwdChangeMsg', 'Network error updating password.', 'error');
        } finally {
            btn.disabled = false;
        }
    });

    document.getElementById('refreshSessionsBtn')?.addEventListener('click', loadUserSessions);
    document.getElementById('activeSessionsList')?.addEventListener('click', async (e) => {
        const btn = e.target.closest('button[data-revoke-session]');
        if (!btn) return;
        const id = Number(btn.getAttribute('data-revoke-session'));
        const isCurr = btn.getAttribute('data-current') === 'true';
        try {
            const { ok, data } = await apiFetch(`/auth/sessions/${id}`, { method: 'DELETE' });
            if (ok) {
                if (isCurr || data?.revokedCurrent) {
                    await revokeAndRedirect('logout');
                } else {
                    showToast('Session revoked.', 'success');
                    loadUserSessions();
                    loadUserActivity();
                }
            } else {
                showToast(data?.message || 'Could not revoke session.', 'error');
            }
        } catch {
            showToast('Network error revoking session.', 'error');
        }
    });

    loadUserSessions();
    loadUserActivity();
}

async function loadUserSessions() {
    const container = document.getElementById('activeSessionsList');
    if (!container) return;

    try {
        const { ok, data } = await apiFetch('/auth/sessions');
        if (!ok || !Array.isArray(data) || data.length === 0) {
            container.innerHTML = `<div class="table-loading">No active sessions found.</div>`;
            return;
        }

        container.innerHTML = data.map(s => `
            <div class="session-row">
                <div class="session-info">
                    <div class="session-title">
                        <i class="fa-solid fa-desktop"></i>
                        ${s.isCurrent ? '<strong>Current Browser Session</strong> <span class="you-tag">THIS DEVICE</span>' : '<span>Signed-in Device</span>'}
                    </div>
                    <div class="session-meta">
                        IP: ${escapeHtml(s.ipAddress)} &bull; Started: ${escapeHtml(formatDateTime(s.createdAt))} &bull; Expires: ${escapeHtml(formatDateTime(s.expiresAt))}
                    </div>
                </div>
                <button type="button" class="row-btn row-btn-danger" data-revoke-session="${s.id}" data-current="${s.isCurrent}">
                    <i class="fa-solid fa-ban"></i> ${s.isCurrent ? 'Sign Out' : 'Revoke'}
                </button>
            </div>
        `).join('');
    } catch {
        container.innerHTML = `<div class="table-loading">Unable to load sessions.</div>`;
    }
}

async function loadUserActivity() {
    const container = document.getElementById('userActivityTimeline');
    if (!container) return;

    try {
        const { ok, data } = await apiFetch('/auth/activity');
        if (!ok || !Array.isArray(data) || data.length === 0) {
            container.innerHTML = `<div class="table-loading">No account activity recorded yet.</div>`;
            return;
        }

        container.innerHTML = data.map(item => {
            const action = String(item.action || 'EVENT');
            let icon = 'fa-circle-info';
            let colorClass = 'icon-blue';
            if (action.includes('LOGIN_SUCCESS')) { icon = 'fa-right-to-bracket'; colorClass = 'icon-green'; }
            else if (action.includes('PASSWORD')) { icon = 'fa-key'; colorClass = 'icon-purple'; }
            else if (action.includes('FAIL') || action.includes('REVOKED') || action.includes('LOCKED')) { icon = 'fa-shield-halved'; colorClass = 'icon-amber'; }

            return `
                <div class="timeline-item">
                    <div class="timeline-icon ${colorClass}">
                        <i class="fa-solid ${icon}"></i>
                    </div>
                    <div class="timeline-content">
                        <div class="timeline-title">${escapeHtml(action.replace(/_/g, ' '))}</div>
                        <div class="timeline-meta">${escapeHtml(item.details || '')} &bull; ${escapeHtml(formatDateTime(item.createdAt))}</div>
                    </div>
                </div>
            `;
        }).join('');
    } catch {
        container.innerHTML = `<div class="table-loading">Unable to load activity.</div>`;
    }
}

// Start
bootstrapDashboard();
