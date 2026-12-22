/**
 * =========================================================================
 * Hello Buddy — Employee & Access Management System (Frontend SPA Shell)
 * Single cohesive Vanilla JS app powering admin.html, hr.html, and user.html
 * Zero fake/hardcoded data — every action calls real ASP.NET Core APIs.
 * =========================================================================
 */

const isLocalEnv = window.location.hostname === 'localhost' ||
                   window.location.hostname === '127.0.0.1' ||
                   window.location.protocol === 'file:';

const API_BASE = isLocalEnv ? 'http://localhost:5000/api' : `${window.location.origin}/api`;

const SESSION_KEYS = {
    token: 'hb_session_token',
    user: 'hb_session_user',
    expiresAt: 'hb_session_expires',
    internalNav: 'hb_internal_nav'
};

const PAGE_ROLE = document.body.getAttribute('data-page-role') || 'user';
const IDLE_WARN_MS = 14 * 60 * 1000;
const IDLE_LOGOUT_MS = 15 * 60 * 1000;

const state = {
    user: null,
    activeView: 'dashboard',
    viewHistory: ['dashboard'],
    viewIndex: 0,
    departments: [],
    designations: [],
    roles: [],
    permissions: [],
    leaveTypes: [],
    deptById: new Map(),
    desigById: new Map(),
    roleById: new Map(),
    leaveTypeById: new Map(),
    empPage: 1,
    empSearch: '',
    empDept: '',
    empStatus: '',
    clockTimer: null,
    idleWarnTimer: null,
    idleLogoutTimer: null,
    countdownTimer: null,
    revoking: false
};

// ==================== UTILITIES ====================
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
}[c]));

const fmtDate = (v) => v ? new Date(String(v).length === 10 ? v + 'T00:00:00' : v).toLocaleDateString() : '—';
const fmtDT = (v) => {
    if (!v) return '—';
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
};
const fmtTime = (v) => {
    if (!v) return '—';
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
};
const localTodayStr = () => {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
};
const utcTodayStr = () => new Date().toISOString().slice(0, 10);
const findTodayAttendance = (items) => {
    if (!Array.isArray(items) || items.length === 0) return null;
    const local = localTodayStr();
    const utc = utcTodayStr();
    return items.find(a => {
        const wd = String(a.workDate || '').slice(0, 10);
        return wd === local || wd === utc;
    }) || items.find(a => a.checkInTime && !a.checkOutTime) || null;
};

const humanizeCol = (key) => String(key || '')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, c => c.toUpperCase());

const fmtMinutes = (m) => {
    if (m === null || m === undefined) return '—';
    const h = Math.floor(m / 60);
    const min = m % 60;
    return `${h}h ${min}m`;
};

const statusBadge = (status) => {
    const s = String(status || '').toLowerCase();
    if (['active', 'present', 'approved'].includes(s)) return `<span class="ems-badge badge-green">${esc(status)}</span>`;
    if (['pending', 'late', 'halfday', 'onleave'].includes(s)) return `<span class="ems-badge badge-amber">${esc(status)}</span>`;
    if (['rejected', 'absent', 'inactive', 'terminated', 'locked', 'disabled'].includes(s)) return `<span class="ems-badge badge-red">${esc(status)}</span>`;
    if (s === 'cancelled') return `<span class="ems-badge badge-slate">${esc(status)}</span>`;
    return `<span class="ems-badge badge-indigo">${esc(status)}</span>`;
};

function hasPerm(perm) {
    if (!state.user) return false;
    if ((state.user.roles || []).some(r => r === 'Super Admin')) return true;
    return (state.user.permissions || []).includes(perm);
}

function getToken() { return sessionStorage.getItem(SESSION_KEYS.token); }

function clearSessionStorage() {
    Object.values(SESSION_KEYS).forEach(k => sessionStorage.removeItem(k));
    sessionStorage.removeItem('hb_nav_stack');
    sessionStorage.removeItem('hb_nav_index');
    localStorage.removeItem('currentUser');
    localStorage.removeItem('authToken');
}

function toast(msg, type = 'info') {
    let wrap = document.getElementById('emsToastWrap');
    if (!wrap) {
        wrap = document.createElement('div');
        wrap.id = 'emsToastWrap';
        wrap.className = 'ems-toast-wrap';
        document.body.appendChild(wrap);
    }
    const icons = { success: 'fa-circle-check', error: 'fa-circle-xmark', warning: 'fa-triangle-exclamation', info: 'fa-circle-info' };
    const el = document.createElement('div');
    el.className = `ems-toast ${type}`;
    el.innerHTML = `<i class="fa-solid ${icons[type] || 'fa-circle-info'}"></i><span>${esc(msg)}</span>`;
    wrap.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 220); }, 3500);
}

const _apiCache = new Map();
const _inflightGets = new Map();
const API_CACHE_TTL_MS = 30000;

function invalidateApiCache(prefix = '') {
    if (!prefix) { _apiCache.clear(); return; }
    for (const k of _apiCache.keys()) {
        if (k.startsWith(prefix)) _apiCache.delete(k);
    }
}

async function api(path, opts = {}) {
    const method = (opts.method || 'GET').toUpperCase();
    const useCache = method === 'GET' && !opts.raw && !opts.noCache && path !== '/auth/me';

    if (useCache) {
        const cached = _apiCache.get(path);
        if (cached && (Date.now() - cached.ts) < (opts.cacheTtlMs || API_CACHE_TTL_MS)) {
            return cached.res;
        }
        if (_inflightGets.has(path)) return _inflightGets.get(path);
    } else if (method !== 'GET') {
        invalidateApiCache();
    }

    const exec = (async () => {
        const token = getToken();
        const res = await fetch(`${API_BASE}${path}`, {
            method,
            credentials: 'include',
            cache: 'no-store',
            headers: {
                'Accept': 'application/json',
                ...(opts.body ? { 'Content-Type': 'application/json' } : {}),
                ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
                ...(opts.headers || {})
            },
            body: opts.body ? JSON.stringify(opts.body) : undefined
        });

        if (res.status === 401 && !opts.skipAuthRedirect) {
            await revokeAndRedirect('expired');
            throw new Error('Session expired');
        }

        if (opts.raw) return res;
        const data = await res.json().catch(() => null);
        const result = { ok: res.ok, status: res.status, data };
        if (useCache && res.ok) {
            _apiCache.set(path, { ts: Date.now(), res: result });
        }
        return result;
    })();

    if (useCache) {
        _inflightGets.set(path, exec);
        try { return await exec; }
        finally { _inflightGets.delete(path); }
    }
    return exec;
}

async function downloadCsv(path, filename) {
    try {
        const res = await api(path, { raw: true });
        if (!res.ok) {
            const err = await res.json().catch(() => null);
            toast(err?.message || 'Export failed.', 'error');
            return;
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast(`Exported ${filename}`, 'success');
    } catch {
        toast('Export failed.', 'error');
    }
}

// ==================== SECURITY: BACK/FORWARD & IDLE ====================
function isBrowserBackForward() {
    try {
        const nav = performance.getEntriesByType('navigation');
        return nav?.length ? nav[0].type === 'back_forward' : false;
    } catch { return false; }
}

async function revokeAndRedirect(reason = 'logout') {
    if (state.revoking) return;
    state.revoking = true;
    document.body.classList.add('auth-checking');
    clearInterval(state.clockTimer);
    clearTimeout(state.idleWarnTimer);
    clearTimeout(state.idleLogoutTimer);
    clearInterval(state.countdownTimer);
    const token = getToken();
    clearSessionStorage();
    try {
        await fetch(`${API_BASE}/auth/logout`, {
            method: 'POST',
            credentials: 'include',
            keepalive: true,
            headers: {
                'Content-Type': 'application/json',
                ...(token ? { 'Authorization': `Bearer ${token}` } : {})
            },
            body: JSON.stringify({ reason })
        });
    } catch { }
    window.location.replace(`index.html?reason=${encodeURIComponent(reason)}`);
}

window.addEventListener('pageshow', (e) => {
    if (e.persisted || isBrowserBackForward()) revokeAndRedirect('back_forward');
});

function resetIdle() {
    if (!state.user || state.revoking) return;
    clearTimeout(state.idleWarnTimer);
    clearTimeout(state.idleLogoutTimer);
    clearInterval(state.countdownTimer);
    closeModal();
    state.idleWarnTimer = setTimeout(() => {
        let secs = 60;
        openModal('Session Expiring Soon', `
            <p style="font-size:13.5px;color:var(--ems-muted);line-height:1.5;">
                You have been inactive. For your security, you will be signed out in <strong id="idleCd">60</strong> seconds.
            </p>
            <div class="ems-modal-actions">
                <button class="ems-btn ems-btn-danger" id="idleOutBtn">Sign Out</button>
                <button class="ems-btn ems-btn-primary" id="idleStayBtn">Stay Signed In</button>
            </div>
        `, true);
        state.countdownTimer = setInterval(() => {
            secs = Math.max(0, secs - 1);
            const cd = document.getElementById('idleCd');
            if (cd) cd.textContent = String(secs);
        }, 1000);
        document.getElementById('idleStayBtn')?.addEventListener('click', () => { resetIdle(); api('/auth/me').catch(() => { }); });
        document.getElementById('idleOutBtn')?.addEventListener('click', () => revokeAndRedirect('logout'));
    }, IDLE_WARN_MS);
    state.idleLogoutTimer = setTimeout(() => revokeAndRedirect('timeout'), IDLE_LOGOUT_MS);
}

// ==================== MODAL HELPERS ====================
function openModal(title, bodyHtml, small = false) {
    let backdrop = document.getElementById('emsModalBackdrop');
    if (!backdrop) {
        backdrop = document.createElement('div');
        backdrop.id = 'emsModalBackdrop';
        backdrop.className = 'ems-modal-backdrop';
        backdrop.addEventListener('click', (e) => { if (e.target === backdrop) closeModal(); });
        document.body.appendChild(backdrop);
    }
    backdrop.innerHTML = `
        <div class="ems-modal ${small ? 'modal-sm' : ''}" role="dialog" aria-modal="true">
            <div class="ems-modal-header">
                <h3>${title}</h3>
                <button type="button" class="ems-modal-close" id="emsModalCloseBtn" aria-label="Close">&times;</button>
            </div>
            <div id="emsModalBody">${bodyHtml}</div>
        </div>
    `;
    backdrop.hidden = false;
    document.body.classList.add('modal-open');
    document.getElementById('emsModalCloseBtn')?.addEventListener('click', closeModal);
}

function closeModal() {
    const backdrop = document.getElementById('emsModalBackdrop');
    if (backdrop) backdrop.hidden = true;
    document.body.classList.remove('modal-open');
}

function modalAlert(id, msg, type = 'error') {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = msg;
    el.className = `ems-alert ${type}`;
}

function confirmLogout() {
    openModal('<i class="fa-solid fa-right-from-bracket"></i> Sign Out', `
        <p style="font-size:13.5px;color:var(--ems-muted);line-height:1.5;">
            Your server-side session token will be revoked immediately. Sign out now?
        </p>
        <div class="ems-modal-actions">
            <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
            <button type="button" class="ems-btn ems-btn-danger" id="emsConfirmOut">Sign Out</button>
        </div>
    `, true);
    document.getElementById('emsConfirmOut')?.addEventListener('click', () => revokeAndRedirect('logout'));
}
window.__emsCloseModal = closeModal;

// ==================== SHELL & NAVIGATION ====================
function getMenuItems() {
    const items = [];
    const role = state.user.role || 'Employee';

    items.push({ section: 'Workspace' });
    items.push({ id: 'dashboard', label: 'Dashboard', icon: 'fa-chart-pie' });

    if (hasPerm('ViewEmployees') || hasPerm('CreateEmployee') || hasPerm('UpdateEmployee')) {
        items.push({ id: 'employees', label: 'Employees', icon: 'fa-id-card-clip' });
    }
    if (hasPerm('ManageDepartments') || hasPerm('ViewEmployees')) {
        items.push({ id: 'departments', label: 'Departments', icon: 'fa-building' });
    }

    items.push({ section: 'Operations' });
    items.push({ id: 'my-attendance', label: 'My Attendance', icon: 'fa-clock' });
    if (hasPerm('ViewAttendance') || hasPerm('ManageAttendance')) {
        items.push({ id: 'attendance', label: 'Attendance Records', icon: 'fa-calendar-check' });
    }
    items.push({ id: 'my-leaves', label: 'My Leaves', icon: 'fa-plane-departure' });
    if (hasPerm('ApproveLeave')) {
        items.push({ id: 'leaves', label: 'Leave Approvals', icon: 'fa-clipboard-check' });
    }

    if (hasPerm('ViewReports') || hasPerm('ManageUsers') || hasPerm('ManageRoles') || hasPerm('ViewAuditLogs')) {
        items.push({ section: 'Administration' });
    }
    if (hasPerm('ViewReports')) items.push({ id: 'reports', label: 'Reports & Export', icon: 'fa-file-chart-column' });
    if (hasPerm('ManageUsers')) items.push({ id: 'users', label: 'User Accounts', icon: 'fa-users-gear' });
    if (hasPerm('ManageRoles')) items.push({ id: 'roles', label: 'Roles & Permissions', icon: 'fa-user-shield' });
    if (hasPerm('ViewAuditLogs')) items.push({ id: 'audit', label: 'Audit Logs', icon: 'fa-terminal' });

    items.push({ section: 'Account' });
    items.push({ id: 'profile', label: 'Profile & Security', icon: 'fa-gear' });
    return items;
}

function renderShell() {
    const root = document.getElementById('emsAppRoot');
    const role = state.user.role || 'Employee';
    const roleCls = role === 'Super Admin' ? '' : (role === 'Employee' ? 'role-emp' : 'role-hr');
    const menuHtml = getMenuItems().map(it => {
        if (it.section) return `<div class="ems-nav-section-label">${esc(it.section)}</div>`;
        return `<button type="button" class="ems-nav-item ${state.activeView === it.id ? 'active' : ''}" data-view="${it.id}">
            <i class="fa-solid ${it.icon}"></i><span>${esc(it.label)}</span>
        </button>`;
    }).join('');

    root.innerHTML = `
        <div class="ems-shell">
            <div class="ems-sidebar-backdrop" id="emsSidebarBackdrop"></div>
            <aside class="ems-sidebar" id="emsSidebar">
                <div class="ems-sidebar-brand">
                    <div class="ems-brand-icon"><i class="fa-solid fa-handshake-angle"></i></div>
                    <div class="ems-brand-text">
                        <strong>Hello Buddy</strong>
                        <span>EMS Portal</span>
                    </div>
                </div>
                <nav class="ems-nav" id="emsSidebarNav">${menuHtml}</nav>
                <div class="ems-sidebar-footer">
                    <button type="button" class="ems-btn ems-btn-danger" style="width:100%" id="emsSideLogoutBtn">
                        <i class="fa-solid fa-right-from-bracket"></i> Sign Out
                    </button>
                </div>
            </aside>
            <div class="ems-main">
                <header class="ems-topbar">
                    <div class="ems-topbar-left">
                        <button type="button" class="ems-mobile-toggle" id="emsMobileToggle" aria-label="Open menu">
                            <i class="fa-solid fa-bars"></i>
                        </button>
                        <div class="ems-history-group" role="group" aria-label="Back and Forward navigation">
                            <button type="button" class="ems-hist-btn" id="emsBackBtn" title="Back">
                                <i class="fa-solid fa-arrow-left"></i><span>Back</span>
                            </button>
                            <button type="button" class="ems-hist-btn" id="emsFwdBtn" title="Forward" disabled>
                                <span>Forward</span><i class="fa-solid fa-arrow-right"></i>
                            </button>
                        </div>
                        <h1 class="ems-page-title" id="emsPageTitle">Dashboard</h1>
                    </div>
                    <div class="ems-topbar-right">
                        <span class="ems-role-pill ${roleCls}"><i class="fa-solid fa-shield-halved"></i> ${esc(role)}</span>
                        <span class="ems-user-chip">${esc(state.user.fullName || state.user.username)}</span>
                        <button type="button" class="ems-btn ems-btn-sm ems-btn-danger" id="emsTopLogoutBtn" title="Sign Out">
                            <i class="fa-solid fa-right-from-bracket"></i>
                        </button>
                    </div>
                </header>
                <main class="ems-content" id="emsViewContainer">
                    <div class="ems-empty"><i class="fa-solid fa-spinner fa-spin"></i> Loading...</div>
                </main>
            </div>
        </div>
    `;

    // Bind navigation
    document.querySelectorAll('#emsSidebarNav .ems-nav-item').forEach(btn => {
        btn.addEventListener('click', () => {
            navigateView(btn.getAttribute('data-view'));
            closeMobileSidebar();
        });
    });

    document.getElementById('emsBackBtn')?.addEventListener('click', () => {
        if (state.viewIndex > 0) {
            state.viewIndex--;
            renderView(state.viewHistory[state.viewIndex], false);
        } else {
            confirmLogout();
        }
    });

    document.getElementById('emsFwdBtn')?.addEventListener('click', () => {
        if (state.viewIndex < state.viewHistory.length - 1) {
            state.viewIndex++;
            renderView(state.viewHistory[state.viewIndex], false);
        }
    });

    document.getElementById('emsSideLogoutBtn')?.addEventListener('click', confirmLogout);
    document.getElementById('emsTopLogoutBtn')?.addEventListener('click', confirmLogout);
    document.getElementById('emsMobileToggle')?.addEventListener('click', () => {
        document.getElementById('emsSidebar').classList.toggle('open');
        document.getElementById('emsSidebarBackdrop').classList.toggle('open');
    });
    document.getElementById('emsSidebarBackdrop')?.addEventListener('click', closeMobileSidebar);
}

function closeMobileSidebar() {
    document.getElementById('emsSidebar')?.classList.remove('open');
    document.getElementById('emsSidebarBackdrop')?.classList.remove('open');
}

function updateHistoryButtons() {
    const back = document.getElementById('emsBackBtn');
    const fwd = document.getElementById('emsFwdBtn');
    if (back) {
        back.disabled = false;
        back.title = state.viewIndex > 0 ? `Back to ${state.viewHistory[state.viewIndex - 1]}` : 'Back to Login (Sign Out)';
    }
    if (fwd) {
        fwd.disabled = state.viewIndex >= state.viewHistory.length - 1;
    }
}

function navigateView(viewId) {
    if (state.activeView === viewId) {
        renderView(viewId, false);
        return;
    }
    state.viewHistory = state.viewHistory.slice(0, state.viewIndex + 1);
    state.viewHistory.push(viewId);
    state.viewIndex = state.viewHistory.length - 1;
    renderView(viewId, false);
}

async function renderView(viewId) {
    state.activeView = viewId;
    clearInterval(state.clockTimer);
    document.querySelectorAll('#emsSidebarNav .ems-nav-item').forEach(b => {
        b.classList.toggle('active', b.getAttribute('data-view') === viewId);
    });
    updateHistoryButtons();

    const titles = {
        dashboard: 'Dashboard Overview',
        employees: 'Employee Management',
        departments: 'Department Management',
        'my-attendance': 'My Attendance',
        attendance: 'Attendance & Corrections',
        'my-leaves': 'My Leave Requests',
        leaves: 'Leave Approvals',
        reports: 'Reports & Analytics',
        users: 'User Account Management',
        roles: 'Roles & Permissions',
        audit: 'Security Audit Logs',
        profile: 'Profile & Security Settings'
    };
    const titleEl = document.getElementById('emsPageTitle');
    if (titleEl) titleEl.textContent = titles[viewId] || 'Hello Buddy EMS';

    const container = document.getElementById('emsViewContainer');
    container.innerHTML = `<div class="ems-empty"><i class="fa-solid fa-spinner fa-spin"></i> Loading data...</div>`;

    try {
        switch (viewId) {
            case 'dashboard': return await viewDashboard(container);
            case 'employees': return await viewEmployees(container);
            case 'departments': return await viewDepartments(container);
            case 'my-attendance': return await viewMyAttendance(container);
            case 'attendance': return await viewAttendanceAdmin(container);
            case 'my-leaves': return await viewMyLeaves(container);
            case 'leaves': return await viewLeaveApprovals(container);
            case 'reports': return await viewReports(container);
            case 'users': return await viewUsers(container);
            case 'roles': return await viewRoles(container);
            case 'audit': return await viewAuditLogs(container);
            case 'profile': return await viewProfile(container);
        }
    } catch (err) {
        if (!state.revoking) {
            container.innerHTML = `<div class="ems-card"><div class="ems-alert error">Could not load this view. Please verify the ASP.NET Core backend is running.</div></div>`;
        }
    }
}

function rebuildRefIndexes() {
    state.deptById = new Map((state.departments || []).map(d => [d.id, d]));
    state.desigById = new Map((state.designations || []).map(d => [d.id, d]));
    state.roleById = new Map((state.roles || []).map(r => [r.id, r]));
    state.leaveTypeById = new Map((state.leaveTypes || []).map(l => [l.id, l]));
}

async function preloadRefData() {
    const REF_TTL = 5 * 60 * 1000;
    const reqs = [
        api('/departments', { cacheTtlMs: REF_TTL }).then(r => { if (r.ok) state.departments = r.data || []; }),
        api('/departments/designations', { cacheTtlMs: REF_TTL }).then(r => { if (r.ok) state.designations = r.data || []; }),
        api('/leaves/types', { cacheTtlMs: REF_TTL }).then(r => { if (r.ok) state.leaveTypes = r.data || []; })
    ];
    if (hasPerm('ManageRoles') || hasPerm('ManageUsers') || hasPerm('CreateEmployee')) {
        reqs.push(api('/roles', { cacheTtlMs: REF_TTL }).then(r => { if (r.ok) state.roles = r.data || []; }));
    }
    if (hasPerm('ManageRoles') || hasPerm('ManageUsers')) {
        reqs.push(api('/permissions', { cacheTtlMs: REF_TTL }).then(r => { if (r.ok) state.permissions = r.data || []; }));
    }
    await Promise.all(reqs);
    rebuildRefIndexes();
}

function bindCheckInOut(btnId, endpoint, onSuccess) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.addEventListener('click', async () => {
        if (btn.disabled) return;
        const origHtml = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Processing...`;
        try {
            const r = await api(endpoint, { method: 'POST', body: { workDate: localTodayStr() } });
            toast(
                r.data?.message || (r.ok ? 'Success!' : 'Action failed. Please try again.'),
                r.ok ? 'success' : 'error'
            );
            if (r.ok) {
                await onSuccess();
            } else {
                btn.disabled = false;
                btn.innerHTML = origHtml;
            }
        } catch {
            toast('Network error. Please try again.', 'error');
            btn.disabled = false;
            btn.innerHTML = origHtml;
        }
    });
}

// ==================== VIEW: DASHBOARD ====================
async function viewDashboard(el) {
    if (state.user.role === 'Super Admin' || (PAGE_ROLE === 'admin' && hasPerm('ManageUsers'))) {
        const { ok, data } = await api('/dashboard/admin');
        if (!ok || !data) { el.innerHTML = `<div class="ems-card">Failed to load admin dashboard.</div>`; return; }

        const maxCount = Math.max(1, ...(data.departmentBreakdown || []).map(d => d.count));
        const deptBars = (data.departmentBreakdown || []).map(d => `
            <div class="dept-bar-row">
                <div class="dept-bar-label"><span>${esc(d.name)} (${esc(d.code)})</span><strong>${d.count}</strong></div>
                <div class="dept-bar-track"><div class="dept-bar-fill" style="width:${Math.round((d.count / maxCount) * 100)}%"></div></div>
            </div>
        `).join('') || '<div class="ems-empty">No departments yet.</div>';

        const logsHtml = (data.recentAuditLogs || []).map(l => `
            <div class="ems-log-line">
                <span class="ems-log-time">[${esc(fmtDT(l.createdAt))}]</span>
                <span class="ems-log-tag">[${esc(l.action)}]</span>
                <span>${esc(l.username || 'system')}: ${esc(l.details || '')}</span>
            </div>
        `).join('') || '<div class="ems-empty">No audit events yet.</div>';

        el.innerHTML = `
            <div class="ems-kpi-grid">
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-indigo"><i class="fa-solid fa-users"></i></div><div><span class="ems-kpi-label">Total Employees</span><div class="ems-kpi-value">${data.totalEmployees}</div><span class="ems-kpi-sub">${data.activeEmployees} active • ${data.inactiveEmployees} inactive</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-emerald"><i class="fa-solid fa-building"></i></div><div><span class="ems-kpi-label">Departments</span><div class="ems-kpi-value">${data.totalDepartments}</div><span class="ems-kpi-sub">Active units</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-sky"><i class="fa-solid fa-calendar-check"></i></div><div><span class="ems-kpi-label">Present Today</span><div class="ems-kpi-value">${data.todayAttendance?.present ?? 0}</div><span class="ems-kpi-sub">${data.todayAttendance?.late ?? 0} late • ${data.todayAttendance?.absent ?? 0} absent</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-amber"><i class="fa-solid fa-plane-departure"></i></div><div><span class="ems-kpi-label">Pending Approvals</span><div class="ems-kpi-value">${data.pendingLeaves + data.pendingCorrections}</div><span class="ems-kpi-sub">${data.pendingLeaves} leaves • ${data.pendingCorrections} corrections</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-purple"><i class="fa-solid fa-satellite-dish"></i></div><div><span class="ems-kpi-label">Active Sessions</span><div class="ems-kpi-value">${data.activeSessions}</div><span class="ems-kpi-sub">${data.lockedUsers} locked account(s)</span></div></div>
            </div>
            <div class="ems-grid-2">
                <div class="ems-card">
                    <div class="ems-card-header"><h3><i class="fa-solid fa-sitemap"></i> Employees by Department</h3><button class="ems-btn ems-btn-sm" data-goto="departments">Manage</button></div>
                    ${deptBars}
                </div>
                <div class="ems-card">
                    <div class="ems-card-header"><h3><i class="fa-solid fa-terminal"></i> Recent Audit Trail</h3><button class="ems-btn ems-btn-sm" data-goto="audit">View All</button></div>
                    <div class="ems-terminal">${logsHtml}</div>
                </div>
            </div>
        `;
        el.querySelectorAll('[data-goto]').forEach(b => b.addEventListener('click', () => navigateView(b.getAttribute('data-goto'))));
        return;
    }

    if (hasPerm('ViewEmployees') || hasPerm('ApproveLeave')) {
        const { ok, data } = await api('/dashboard/hr');
        if (!ok || !data) { el.innerHTML = `<div class="ems-card">Failed to load HR dashboard.</div>`; return; }
        el.innerHTML = `
            <div class="ems-kpi-grid">
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-indigo"><i class="fa-solid fa-users"></i></div><div><span class="ems-kpi-label">Employees (${esc(data.scope)})</span><div class="ems-kpi-value">${data.totalEmployees}</div><span class="ems-kpi-sub">${data.activeEmployees} active</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-emerald"><i class="fa-solid fa-user-check"></i></div><div><span class="ems-kpi-label">Present Today</span><div class="ems-kpi-value">${data.presentToday}</div><span class="ems-kpi-sub">${data.lateToday} late</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-amber"><i class="fa-solid fa-hourglass-half"></i></div><div><span class="ems-kpi-label">Pending Leaves</span><div class="ems-kpi-value">${data.pendingLeaves}</div><span class="ems-kpi-sub">Awaiting decision</span></div></div>
                <div class="ems-kpi-card"><div class="ems-kpi-icon ic-sky"><i class="fa-solid fa-pen-to-square"></i></div><div><span class="ems-kpi-label">Pending Corrections</span><div class="ems-kpi-value">${data.pendingCorrections}</div><span class="ems-kpi-sub">Attendance requests</span></div></div>
            </div>
            <div class="ems-card">
                <div class="ems-card-header"><h3><i class="fa-solid fa-bolt"></i> Quick Actions</h3></div>
                <div class="ems-filter-row">
                    ${hasPerm('ViewEmployees') ? '<button class="ems-btn ems-btn-primary" data-goto="employees"><i class="fa-solid fa-users"></i> Employee Directory</button>' : ''}
                    ${hasPerm('ApproveLeave') ? '<button class="ems-btn ems-btn-success" data-goto="leaves"><i class="fa-solid fa-clipboard-check"></i> Review Leaves</button>' : ''}
                    ${hasPerm('ViewAttendance') ? '<button class="ems-btn" data-goto="attendance"><i class="fa-solid fa-calendar-check"></i> Attendance</button>' : ''}
                    ${hasPerm('ViewReports') ? '<button class="ems-btn" data-goto="reports"><i class="fa-solid fa-file-export"></i> Reports</button>' : ''}
                </div>
            </div>
        `;
        el.querySelectorAll('[data-goto]').forEach(b => b.addEventListener('click', () => navigateView(b.getAttribute('data-goto'))));
        return;
    }

    // Employee Dashboard
    clearInterval(state.clockTimer);
    const { ok, data } = await api('/dashboard/employee');
    if (!ok || !data) { el.innerHTML = `<div class="ems-card">Failed to load employee dashboard.</div>`; return; }
    const att = data.todayAttendance;
    const emp = data.employee;
    const checkedIn = Boolean(att && att.checkInTime);
    const checkedOut = Boolean(att && att.checkOutTime);

    const balCards = (data.leaveBalances || []).map(b => `
        <div class="ems-kpi-card">
            <div class="ems-kpi-icon ic-indigo"><i class="fa-solid fa-umbrella-beach"></i></div>
            <div><span class="ems-kpi-label">${esc(b.leaveType)}</span><div class="ems-kpi-value">${b.remaining}</div><span class="ems-kpi-sub">${b.used} used / ${b.allocated} allocated</span></div>
        </div>
    `).join('');

    el.innerHTML = `
        <div class="att-hero">
            <div>
                <div style="font-size:12px;text-transform:uppercase;letter-spacing:0.8px;color:var(--ems-muted);">${esc(emp ? `${emp.employeeCode} • ${emp.departmentName}` : state.user.username)} • Office Time: 9:00 AM – 6:00 PM</div>
                <div class="att-hero-clock" id="emsLiveClock">--:--:--</div>
                <div style="font-size:13px;margin-top:4px;">
                    ${!emp ? '<span style="color:#f59e0b;">No employee profile linked to this account. Contact HR/Admin.</span>'
                      : checkedOut ? `Checked out at ${fmtTime(att.checkOutTime)} (${fmtMinutes(att.workMinutes)}) ${statusBadge(att.status)}`
                      : checkedIn ? `Checked in at ${fmtTime(att.checkInTime)} ${statusBadge(att.status)}`
                      : 'You have not checked in yet today.'}
                </div>
            </div>
            <div class="ems-filter-row">
                <button class="ems-btn ems-btn-success" id="heroCheckInBtn" ${!emp || checkedIn ? 'disabled' : ''}>
                    <i class="fa-solid fa-right-to-bracket"></i> Check In
                </button>
                <button class="ems-btn ems-btn-warn" id="heroCheckOutBtn" ${!emp || !checkedIn || checkedOut ? 'disabled' : ''}>
                    <i class="fa-solid fa-right-from-bracket"></i> Check Out
                </button>
            </div>
        </div>
        <div class="ems-kpi-grid">
            <div class="ems-kpi-card"><div class="ems-kpi-icon ic-emerald"><i class="fa-solid fa-calendar-days"></i></div><div><span class="ems-kpi-label">Days Attended (Month)</span><div class="ems-kpi-value">${data.monthPresentDays}</div></div></div>
            <div class="ems-kpi-card"><div class="ems-kpi-icon ic-amber"><i class="fa-solid fa-hourglass-half"></i></div><div><span class="ems-kpi-label">Pending Leaves</span><div class="ems-kpi-value">${data.pendingLeaves}</div></div></div>
            <div class="ems-kpi-card"><div class="ems-kpi-icon ic-sky"><i class="fa-solid fa-circle-check"></i></div><div><span class="ems-kpi-label">Approved Leaves</span><div class="ems-kpi-value">${data.approvedLeaves}</div></div></div>
            <div class="ems-kpi-card"><div class="ems-kpi-icon ic-purple"><i class="fa-solid fa-laptop"></i></div><div><span class="ems-kpi-label">Active Sessions</span><div class="ems-kpi-value">${data.activeSessions}</div></div></div>
        </div>
        <div class="ems-card">
            <div class="ems-card-header"><h3><i class="fa-solid fa-suitcase"></i> My Leave Balances (${new Date().getFullYear()})</h3><button class="ems-btn ems-btn-primary ems-btn-sm" data-goto="my-leaves"><i class="fa-solid fa-plus"></i> Apply Leave</button></div>
            <div class="ems-kpi-grid" style="margin-bottom:0;">${balCards || '<div class="ems-empty">No leave balances initialized.</div>'}</div>
        </div>
    `;

    const tick = () => {
        const c = document.getElementById('emsLiveClock');
        if (c) c.textContent = new Date().toLocaleTimeString();
    };
    tick();
    state.clockTimer = setInterval(tick, 1000);

    bindCheckInOut('heroCheckInBtn', '/attendance/check-in', () => viewDashboard(el));
    bindCheckInOut('heroCheckOutBtn', '/attendance/check-out', () => viewDashboard(el));
    el.querySelectorAll('[data-goto]').forEach(b => b.addEventListener('click', () => navigateView(b.getAttribute('data-goto'))));
}

// ==================== VIEW: EMPLOYEES ====================
async function viewEmployees(el) {
    const qs = new URLSearchParams({
        page: String(state.empPage),
        pageSize: '25',
        ...(state.empSearch ? { search: state.empSearch } : {}),
        ...(state.empDept ? { departmentId: state.empDept } : {}),
        ...(state.empStatus ? { status: state.empStatus } : {})
    });
    const { ok, data } = await api(`/employees?${qs}`);
    if (!ok || !data) { el.innerHTML = `<div class="ems-card">${esc(data?.message || 'Access denied or failed to load.')}</div>`; return; }

    const deptOpts = state.departments.map(d => `<option value="${d.id}" ${String(d.id) === String(state.empDept) ? 'selected' : ''}>${esc(d.name)}</option>`).join('');
    const rows = (data.items || []).map(e => `
        <tr>
            <td><strong>${esc(e.employeeCode)}</strong></td>
            <td><strong>${esc(e.fullName)}</strong><br><small style="color:var(--ems-muted);">${esc(e.email)}</small></td>
            <td>${esc(e.departmentName)}<br><small style="color:var(--ems-muted);">${esc(e.designationTitle || '—')}</small></td>
            <td>${esc(e.username || 'No login')}</td>
            <td>${fmtDate(e.joiningDate)}</td>
            <td>${statusBadge(e.isActive ? e.employmentStatus : 'Inactive')}</td>
            <td>
                <div class="ems-filter-row">
                    ${hasPerm('UpdateEmployee') ? `<button class="ems-btn ems-btn-sm" data-emp-edit="${e.id}" title="Edit"><i class="fa-solid fa-pen"></i></button>` : ''}
                    ${hasPerm('UpdateEmployee') ? `<button class="ems-btn ems-btn-sm ${e.isActive ? 'ems-btn-danger' : 'ems-btn-success'}" data-emp-toggle="${e.id}" data-active="${!e.isActive}" title="${e.isActive ? 'Deactivate' : 'Activate'}"><i class="fa-solid ${e.isActive ? 'fa-user-slash' : 'fa-user-check'}"></i></button>` : ''}
                </div>
            </td>
        </tr>
    `).join('');

    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-id-card-clip"></i> Employee Directory (${data.total})</h2>
                ${hasPerm('CreateEmployee') ? '<button class="ems-btn ems-btn-primary" id="addEmpBtn"><i class="fa-solid fa-user-plus"></i> Add Employee</button>' : ''}
            </div>
            <div class="ems-toolbar">
                <div class="ems-filter-row">
                    <input class="ems-input" id="empSearchInp" placeholder="Search name, code, email..." value="${esc(state.empSearch)}">
                    <select class="ems-select" id="empDeptSel"><option value="">All Departments</option>${deptOpts}</select>
                    <select class="ems-select" id="empStatusSel">
                        <option value="">All Status</option>
                        <option value="Active" ${state.empStatus === 'Active' ? 'selected' : ''}>Active</option>
                        <option value="Inactive" ${state.empStatus === 'Inactive' ? 'selected' : ''}>Inactive</option>
                    </select>
                    <button class="ems-btn" id="empApplyBtn"><i class="fa-solid fa-magnifying-glass"></i> Filter</button>
                </div>
            </div>
            <div class="ems-table-wrap">
                <table class="ems-table">
                    <thead><tr><th>Emp ID</th><th>Employee</th><th>Dept / Designation</th><th>Account</th><th>Joined</th><th>Status</th><th>Actions</th></tr></thead>
                    <tbody>${rows || '<tr><td colspan="7" class="ems-empty">No employees found.</td></tr>'}</tbody>
                </table>
            </div>
            <div class="ems-pagination">
                <span>Page ${data.page} of ${Math.max(1, data.totalPages)} (${data.total} total)</span>
                <div class="ems-filter-row">
                    <button class="ems-btn ems-btn-sm" id="empPrev" ${data.page <= 1 ? 'disabled' : ''}>Prev</button>
                    <button class="ems-btn ems-btn-sm" id="empNext" ${data.page >= data.totalPages ? 'disabled' : ''}>Next</button>
                </div>
            </div>
        </div>
    `;

    document.getElementById('empApplyBtn')?.addEventListener('click', () => {
        state.empSearch = document.getElementById('empSearchInp').value.trim();
        state.empDept = document.getElementById('empDeptSel').value;
        state.empStatus = document.getElementById('empStatusSel').value;
        state.empPage = 1;
        viewEmployees(el);
    });
    document.getElementById('empPrev')?.addEventListener('click', () => { state.empPage--; viewEmployees(el); });
    document.getElementById('empNext')?.addEventListener('click', () => { state.empPage++; viewEmployees(el); });
    document.getElementById('addEmpBtn')?.addEventListener('click', () => openEmployeeModal(null, el));
    el.querySelectorAll('[data-emp-edit]').forEach(b => b.addEventListener('click', () => {
        const emp = data.items.find(x => x.id === Number(b.getAttribute('data-emp-edit')));
        if (emp) openEmployeeModal(emp, el);
    }));
    el.querySelectorAll('[data-emp-toggle]').forEach(b => b.addEventListener('click', async () => {
        const id = Number(b.getAttribute('data-emp-toggle'));
        const nextActive = b.getAttribute('data-active') === 'true';
        const r = await api(`/employees/${id}/status`, { method: 'PATCH', body: { isActive: nextActive } });
        toast(r.data?.message || 'Updated.', r.ok ? 'success' : 'error');
        if (r.ok) viewEmployees(el);
    }));
}

function openEmployeeModal(emp, container) {
    const isEdit = Boolean(emp);
    const deptOpts = state.departments.map(d => `<option value="${d.id}" ${emp && emp.departmentId === d.id ? 'selected' : ''}>${esc(d.name)}</option>`).join('');
    const desigOpts = `<option value="">-- Optional --</option>` + state.designations.map(d => `<option value="${d.id}" ${emp && emp.designationId === d.id ? 'selected' : ''}>${esc(d.title)}</option>`).join('');
    const roleOpts = state.roles.filter(r => r.name !== 'Super Admin' || state.user.role === 'Super Admin').map(r => `<option value="${esc(r.name)}">${esc(r.name)}</option>`).join('');

    openModal(`<i class="fa-solid ${isEdit ? 'fa-user-pen' : 'fa-user-plus'}"></i> ${isEdit ? 'Edit Employee' : 'Add Employee'}`, `
        <div id="empModalErr" class="ems-alert"></div>
        <form id="empForm">
            <div class="ems-form-grid">
                <div class="ems-field"><label>Full Name *</label><input class="ems-input" id="mEmpName" value="${esc(emp?.fullName || '')}" required></div>
                <div class="ems-field"><label>Email *</label><input class="ems-input" type="email" id="mEmpEmail" value="${esc(emp?.email || '')}" required></div>
            </div>
            <div class="ems-form-grid">
                <div class="ems-field"><label>Phone</label><input class="ems-input" id="mEmpPhone" value="${esc(emp?.phone || '')}"></div>
                <div class="ems-field"><label>Joining Date</label><input class="ems-input" type="date" id="mEmpJoin" value="${esc(emp?.joiningDate || new Date().toISOString().slice(0, 10))}"></div>
            </div>
            <div class="ems-form-grid">
                <div class="ems-field"><label>Department *</label><select class="ems-select" id="mEmpDept" required>${deptOpts}</select></div>
                <div class="ems-field"><label>Designation</label><select class="ems-select" id="mEmpDesig">${desigOpts}</select></div>
            </div>
            <div class="ems-field"><label>Address</label><input class="ems-input" id="mEmpAddr" value="${esc(emp?.address || '')}"></div>
            ${!isEdit ? `
            <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin:8px 0;cursor:pointer;">
                <input type="checkbox" id="mEmpCreateAcc"> Also create linked login account
            </label>
            <div id="mEmpAccBox" style="display:none;padding:12px;border-radius:10px;background:rgba(255,255,255,0.05);margin-bottom:8px;">
                <div class="ems-form-grid">
                    <div class="ems-field"><label>Username *</label><input class="ems-input" id="mEmpUser"></div>
                    <div class="ems-field"><label>Role *</label><select class="ems-select" id="mEmpRole">${roleOpts}</select></div>
                </div>
                <div class="ems-field"><label>Initial Password * (letter + number, min 6)</label><input class="ems-input" type="password" id="mEmpPwd"></div>
            </div>` : ''}
            <div class="ems-modal-actions">
                <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
                <button type="submit" class="ems-btn ems-btn-primary">Save Employee</button>
            </div>
        </form>
    `);

    document.getElementById('mEmpCreateAcc')?.addEventListener('change', (e) => {
        document.getElementById('mEmpAccBox').style.display = e.target.checked ? 'block' : 'none';
    });

    document.getElementById('empForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const body = {
            fullName: document.getElementById('mEmpName').value.trim(),
            email: document.getElementById('mEmpEmail').value.trim(),
            phone: document.getElementById('mEmpPhone').value.trim() || null,
            address: document.getElementById('mEmpAddr').value.trim() || null,
            departmentId: Number(document.getElementById('mEmpDept').value),
            designationId: document.getElementById('mEmpDesig').value ? Number(document.getElementById('mEmpDesig').value) : null,
            joiningDate: document.getElementById('mEmpJoin').value || null,
            employmentStatus: emp?.employmentStatus || 'Active'
        };
        if (!isEdit && document.getElementById('mEmpCreateAcc')?.checked) {
            body.createUserAccount = true;
            body.username = document.getElementById('mEmpUser').value.trim();
            body.password = document.getElementById('mEmpPwd').value;
            body.roleName = document.getElementById('mEmpRole').value;
        }
        const r = await api(isEdit ? `/employees/${emp.id}` : '/employees', { method: isEdit ? 'PUT' : 'POST', body });
        if (r.ok) {
            closeModal();
            toast(r.data?.message || 'Employee saved!', 'success');
            await preloadRefData();
            viewEmployees(container);
        } else {
            modalAlert('empModalErr', r.data?.message || 'Failed to save employee.');
        }
    });
}

// ==================== VIEW: DEPARTMENTS ====================
async function viewDepartments(el) {
    const { ok, data } = await api('/departments?includeInactive=true');
    if (!ok) { el.innerHTML = `<div class="ems-card">Failed to load departments.</div>`; return; }
    state.departments = (data || []).filter(d => d.isActive);

    const rows = (data || []).map(d => `
        <tr>
            <td><strong>${esc(d.code)}</strong></td>
            <td><strong>${esc(d.name)}</strong><br><small style="color:var(--ems-muted);">${esc(d.description || '')}</small></td>
            <td>${esc(d.managerName || 'Unassigned')}</td>
            <td>${d.employeeCount} active / ${d.totalEmployeeCount} total</td>
            <td>${statusBadge(d.isActive ? 'Active' : 'Inactive')}</td>
            <td>
                ${hasPerm('ManageDepartments') ? `
                <div class="ems-filter-row">
                    <button class="ems-btn ems-btn-sm" data-dept-edit="${d.id}"><i class="fa-solid fa-pen"></i></button>
                    ${d.isActive ? `<button class="ems-btn ems-btn-sm ems-btn-danger" data-dept-del="${d.id}" title="Deactivate"><i class="fa-solid fa-ban"></i></button>` : ''}
                </div>` : '—'}
            </td>
        </tr>
    `).join('');

    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-building"></i> Departments</h2>
                ${hasPerm('ManageDepartments') ? `
                <div class="ems-filter-row">
                    <button class="ems-btn" id="addDesigBtn"><i class="fa-solid fa-briefcase"></i> Add Designation</button>
                    <button class="ems-btn ems-btn-primary" id="addDeptBtn"><i class="fa-solid fa-plus"></i> Add Department</button>
                </div>` : ''}
            </div>
            <div class="ems-table-wrap">
                <table class="ems-table">
                    <thead><tr><th>Code</th><th>Department</th><th>Manager</th><th>Employees</th><th>Status</th><th>Actions</th></tr></thead>
                    <tbody>${rows || '<tr><td colspan="6" class="ems-empty">No departments.</td></tr>'}</tbody>
                </table>
            </div>
        </div>
    `;

    document.getElementById('addDeptBtn')?.addEventListener('click', () => openDeptModal(null, el));
    document.getElementById('addDesigBtn')?.addEventListener('click', () => {
        const opts = state.departments.map(d => `<option value="${d.id}">${esc(d.name)}</option>`).join('');
        openModal('Add Designation', `
            <div id="desigErr" class="ems-alert"></div>
            <form id="desigForm">
                <div class="ems-field"><label>Title *</label><input class="ems-input" id="dTitle" required></div>
                <div class="ems-form-grid">
                    <div class="ems-field"><label>Department</label><select class="ems-select" id="dDept"><option value="">General</option>${opts}</select></div>
                    <div class="ems-field"><label>Level</label><input class="ems-input" id="dLevel" placeholder="Junior / Mid / Senior"></div>
                </div>
                <div class="ems-modal-actions">
                    <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
                    <button type="submit" class="ems-btn ems-btn-primary">Save</button>
                </div>
            </form>
        `, true);
        document.getElementById('desigForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await api('/departments/designations', { method: 'POST', body: {
                title: document.getElementById('dTitle').value.trim(),
                departmentId: document.getElementById('dDept').value ? Number(document.getElementById('dDept').value) : null,
                level: document.getElementById('dLevel').value.trim() || null
            }});
            if (r.ok) { closeModal(); toast('Designation created!', 'success'); await preloadRefData(); }
            else modalAlert('desigErr', r.data?.message || 'Failed.');
        });
    });

    el.querySelectorAll('[data-dept-edit]').forEach(b => b.addEventListener('click', () => {
        const d = data.find(x => x.id === Number(b.getAttribute('data-dept-edit')));
        if (d) openDeptModal(d, el);
    }));
    el.querySelectorAll('[data-dept-del]').forEach(b => b.addEventListener('click', async () => {
        const id = Number(b.getAttribute('data-dept-del'));
        const r = await api(`/departments/${id}`, { method: 'DELETE' });
        toast(r.data?.message || 'Done.', r.ok ? 'success' : 'error');
        if (r.ok) viewDepartments(el);
    }));
}

function openDeptModal(dept, el) {
    openModal(dept ? 'Edit Department' : 'Create Department', `
        <div id="deptErr" class="ems-alert"></div>
        <form id="deptForm">
            <div class="ems-form-grid">
                <div class="ems-field"><label>Name *</label><input class="ems-input" id="mDeptName" value="${esc(dept?.name || '')}" required></div>
                <div class="ems-field"><label>Code *</label><input class="ems-input" id="mDeptCode" value="${esc(dept?.code || '')}" required></div>
            </div>
            <div class="ems-field"><label>Description</label><textarea class="ems-textarea" id="mDeptDesc" rows="2">${esc(dept?.description || '')}</textarea></div>
            ${dept ? `<label style="display:flex;gap:8px;font-size:13px;"><input type="checkbox" id="mDeptActive" ${dept.isActive ? 'checked' : ''}> Active</label>` : ''}
            <div class="ems-modal-actions">
                <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
                <button type="submit" class="ems-btn ems-btn-primary">Save Department</button>
            </div>
        </form>
    `, true);
    document.getElementById('deptForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const body = {
            name: document.getElementById('mDeptName').value.trim(),
            code: document.getElementById('mDeptCode').value.trim(),
            description: document.getElementById('mDeptDesc').value.trim() || null,
            isActive: dept ? document.getElementById('mDeptActive').checked : true
        };
        const r = await api(dept ? `/departments/${dept.id}` : '/departments', { method: dept ? 'PUT' : 'POST', body });
        if (r.ok) { closeModal(); toast(r.data?.message || 'Saved!', 'success'); await preloadRefData(); viewDepartments(el); }
        else modalAlert('deptErr', r.data?.message || 'Failed.');
    });
}

// ==================== VIEW: MY ATTENDANCE ====================
async function viewMyAttendance(el) {
    clearInterval(state.clockTimer);
    const { ok, data } = await api('/attendance/my');
    const items = ok && Array.isArray(data) ? data : [];
    const todayStr = localTodayStr();
    const todayRec = findTodayAttendance(items);

    const rows = items.map(a => `
        <tr>
            <td><strong>${fmtDate(a.workDate)}</strong></td>
            <td>${fmtTime(a.checkInTime)}</td>
            <td>${fmtTime(a.checkOutTime)}</td>
            <td>${fmtMinutes(a.workMinutes)}</td>
            <td>${statusBadge(a.status)}</td>
            <td>${esc(a.notes || '—')}</td>
            <td>${a.checkInTime ? `<button class="ems-btn ems-btn-sm" data-corr-id="${a.id}"><i class="fa-solid fa-pen-to-square"></i> Request Correction</button>` : '<span style="color:var(--ems-muted);font-size:12px;">On Leave</span>'}</td>
        </tr>
    `).join('');

    el.innerHTML = `
        <div class="att-hero">
            <div>
                <div style="font-size:12px;color:var(--ems-muted);text-transform:uppercase;">Today (${todayStr}) • Office Time: 9:00 AM – 6:00 PM</div>
                <div class="att-hero-clock" id="emsLiveClock">--:--:--</div>
                <div style="font-size:13px;">${todayRec ? `In: ${fmtTime(todayRec.checkInTime)} • Out: ${fmtTime(todayRec.checkOutTime)} ${statusBadge(todayRec.status)}` : 'Not checked in yet.'}</div>
            </div>
            <div class="ems-filter-row">
                <button class="ems-btn ems-btn-success" id="myCheckIn" ${todayRec?.checkInTime ? 'disabled' : ''}><i class="fa-solid fa-right-to-bracket"></i> Check In</button>
                <button class="ems-btn ems-btn-warn" id="myCheckOut" ${!todayRec?.checkInTime || todayRec?.checkOutTime ? 'disabled' : ''}><i class="fa-solid fa-right-from-bracket"></i> Check Out</button>
            </div>
        </div>
        <div class="ems-card">
            <div class="ems-card-header"><h3><i class="fa-solid fa-clock-rotate-left"></i> My Attendance History (${items.length})</h3></div>
            <div class="ems-table-wrap">
                <table class="ems-table">
                    <thead><tr><th>Date</th><th>Check In</th><th>Check Out</th><th>Worked</th><th>Status</th><th>Notes</th><th>Action</th></tr></thead>
                    <tbody>${rows || '<tr><td colspan="7" class="ems-empty">No attendance records yet.</td></tr>'}</tbody>
                </table>
            </div>
        </div>
    `;
    const tick = () => { const c = document.getElementById('emsLiveClock'); if (c) c.textContent = new Date().toLocaleTimeString(); };
    tick();
    state.clockTimer = setInterval(tick, 1000);

    bindCheckInOut('myCheckIn', '/attendance/check-in', () => viewMyAttendance(el));
    bindCheckInOut('myCheckOut', '/attendance/check-out', () => viewMyAttendance(el));
    el.querySelectorAll('[data-corr-id]').forEach(b => b.addEventListener('click', () => {
        const attId = Number(b.getAttribute('data-corr-id'));
        openModal('Request Attendance Correction', `
            <div id="corrErr" class="ems-alert"></div>
            <form id="corrForm">
                <div class="ems-field"><label>Requested Status</label>
                    <select class="ems-select" id="cStatus"><option value="">Keep current</option><option>Present</option><option>Late</option><option>HalfDay</option><option>OnLeave</option></select>
                </div>
                <div class="ems-field"><label>Reason *</label><textarea class="ems-textarea" id="cReason" rows="3" required minlength="5" placeholder="Explain what needs correction..."></textarea></div>
                <div class="ems-modal-actions">
                    <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
                    <button type="submit" class="ems-btn ems-btn-primary">Submit Request</button>
                </div>
            </form>
        `, true);
        document.getElementById('corrForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await api('/attendance/corrections', { method: 'POST', body: {
                attendanceId: attId,
                requestedStatus: document.getElementById('cStatus').value || null,
                reason: document.getElementById('cReason').value.trim()
            }});
            if (r.ok) { closeModal(); toast(r.data?.message || 'Submitted.', 'success'); }
            else modalAlert('corrErr', r.data?.message || 'Failed.');
        });
    }));
}

// ==================== VIEW: ADMIN/HR ATTENDANCE ====================
async function viewAttendanceAdmin(el) {
    const [attRes, corrRes, leaveRes] = await Promise.all([
        api('/attendance'),
        api('/attendance/corrections'),
        api('/leaves')
    ]);
    const allAtt = attRes.ok && Array.isArray(attRes.data) ? attRes.data : [];
    const allCorr = corrRes.ok && Array.isArray(corrRes.data) ? corrRes.data : [];
    const allLeaves = leaveRes.ok && Array.isArray(leaveRes.data) ? leaveRes.data : [];
    const deptOpts = state.departments.map(d => `<option value="${d.id}">${esc(d.name)}</option>`).join('');

    const renderAttTable = (items) => items.map(a => `
        <tr>
            <td>${fmtDate(a.workDate)}</td>
            <td><strong>${esc(a.employeeName)}</strong><br><small style="color:var(--ems-muted);">${esc(a.employeeCode)}</small></td>
            <td>${esc(a.departmentName)}</td>
            <td>${fmtTime(a.checkInTime)}</td>
            <td>${fmtTime(a.checkOutTime)}</td>
            <td>${fmtMinutes(a.workMinutes)}</td>
            <td>${statusBadge(a.status)}</td>
            <td>${esc(a.notes || '—')}</td>
        </tr>
    `).join('') || '<tr><td colspan="8" class="ems-empty">No attendance records match the current filter.</td></tr>';

    const leaveRows = allLeaves.map(l => `
        <tr>
            <td><strong>${esc(l.employeeName)}</strong><br><small style="color:var(--ems-muted);">${esc(l.employeeCode || '')} ${l.departmentName ? '• ' + esc(l.departmentName) : ''}</small></td>
            <td>${esc(l.leaveTypeName)}</td>
            <td>${fmtDate(l.startDate)} → ${fmtDate(l.endDate)} (${l.totalDays}d)</td>
            <td>${esc(l.reason || '—')}</td>
            <td>${statusBadge(l.status)}</td>
            <td>${fmtDT(l.createdAt)}</td>
        </tr>
    `).join('');

    const corrRows = allCorr.map(c => `
        <tr>
            <td>${fmtDate(c.workDate)}</td>
            <td><strong>${esc(c.employeeName)}</strong></td>
            <td>${esc(c.requestedStatus || '—')}</td>
            <td>${esc(c.reason)}</td>
            <td>${statusBadge(c.status)}</td>
            <td>${c.status === 'Pending' && hasPerm('ManageAttendance') ? `
                <div class="ems-filter-row">
                    <button class="ems-btn ems-btn-sm ems-btn-success" data-crev="${c.id}" data-dec="Approved">Approve</button>
                    <button class="ems-btn ems-btn-sm ems-btn-danger" data-crev="${c.id}" data-dec="Rejected">Reject</button>
                </div>` : esc(c.reviewedBy || '—')}
            </td>
        </tr>
    `).join('');

    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h3><i class="fa-solid fa-calendar-check"></i> Organization Attendance Records (<span id="attCount">${allAtt.length}</span>)</h3>
                <button class="ems-btn ems-btn-sm" id="attRefreshBtn"><i class="fa-solid fa-rotate"></i> Refresh</button>
            </div>
            <div class="ems-toolbar">
                <div class="ems-filter-row">
                    <select class="ems-select" id="attDeptFilter"><option value="">All Departments</option>${deptOpts}</select>
                    <select class="ems-select" id="attStatusFilter">
                        <option value="">All Statuses</option>
                        <option value="Present">Present</option>
                        <option value="Late">Late</option>
                        <option value="HalfDay">HalfDay</option>
                        <option value="OnLeave">OnLeave</option>
                        <option value="Absent">Absent</option>
                    </select>
                    <input class="ems-input" type="date" id="attFromFilter" title="From Date">
                    <input class="ems-input" type="date" id="attToFilter" title="To Date">
                    <button class="ems-btn" id="attClearBtn"><i class="fa-solid fa-xmark"></i> Clear</button>
                </div>
            </div>
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr><th>Date</th><th>Employee</th><th>Department</th><th>In</th><th>Out</th><th>Worked</th><th>Status</th><th>Notes</th></tr></thead><tbody id="attTableBody">${renderAttTable(allAtt)}</tbody></table></div>
        </div>
        <div class="ems-card">
            <div class="ems-card-header"><h3><i class="fa-solid fa-plane-departure"></i> Employees on Leave / Leave Records (${allLeaves.length})</h3></div>
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr><th>Employee</th><th>Leave Type</th><th>Leave Dates</th><th>Reason</th><th>Status</th><th>Applied On</th></tr></thead><tbody>${leaveRows || '<tr><td colspan="6" class="ems-empty">No employee leave records yet.</td></tr>'}</tbody></table></div>
        </div>
        <div class="ems-card">
            <div class="ems-card-header"><h3><i class="fa-solid fa-pen-to-square"></i> Attendance Correction Requests (${allCorr.length})</h3></div>
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr><th>Date</th><th>Employee</th><th>Requested Status</th><th>Reason</th><th>Status</th><th>Decision</th></tr></thead><tbody>${corrRows || '<tr><td colspan="6" class="ems-empty">No correction requests.</td></tr>'}</tbody></table></div>
        </div>
    `;

    const applyAttFilter = () => {
        const deptId = document.getElementById('attDeptFilter').value;
        const st = document.getElementById('attStatusFilter').value.toLowerCase();
        const from = document.getElementById('attFromFilter').value;
        const to = document.getElementById('attToFilter').value;
        const filtered = allAtt.filter(a => {
            if (deptId && String(a.departmentId) !== deptId) return false;
            if (st && String(a.status || '').toLowerCase() !== st) return false;
            const wd = String(a.workDate || '').slice(0, 10);
            if (from && wd < from) return false;
            if (to && wd > to) return false;
            return true;
        });
        document.getElementById('attCount').textContent = String(filtered.length);
        document.getElementById('attTableBody').innerHTML = renderAttTable(filtered);
    };
    ['attDeptFilter', 'attStatusFilter', 'attFromFilter', 'attToFilter'].forEach(id => {
        document.getElementById(id)?.addEventListener('change', applyAttFilter);
    });
    document.getElementById('attClearBtn')?.addEventListener('click', () => {
        document.getElementById('attDeptFilter').value = '';
        document.getElementById('attStatusFilter').value = '';
        document.getElementById('attFromFilter').value = '';
        document.getElementById('attToFilter').value = '';
        applyAttFilter();
    });
    document.getElementById('attRefreshBtn')?.addEventListener('click', () => viewAttendanceAdmin(el));

    el.querySelectorAll('[data-crev]').forEach(b => b.addEventListener('click', async () => {
        const r = await api(`/attendance/corrections/${b.getAttribute('data-crev')}/review`, { method: 'PATCH', body: { decision: b.getAttribute('data-dec') } });
        toast(r.data?.message || 'Updated.', r.ok ? 'success' : 'error');
        if (r.ok) viewAttendanceAdmin(el);
    }));
}

// ==================== VIEW: MY LEAVES ====================
async function viewMyLeaves(el) {
    if (!state.leaveTypes.length) {
        const ltRes = await api('/leaves/types');
        if (ltRes.ok) state.leaveTypes = ltRes.data || [];
    }
    const [balRes, reqRes] = await Promise.all([api('/leaves/balance'), api('/leaves/my')]);
    const balList = balRes.ok && Array.isArray(balRes.data) ? balRes.data : [];
    const reqList = reqRes.ok && Array.isArray(reqRes.data) ? reqRes.data : [];

    const balCards = balList.map(b => `
        <div class="ems-kpi-card"><div class="ems-kpi-icon ic-indigo"><i class="fa-solid fa-calendar-plus"></i></div><div><span class="ems-kpi-label">${esc(b.leaveTypeName)}</span><div class="ems-kpi-value">${b.remainingDays}</div><span class="ems-kpi-sub">${b.usedDays} used / ${b.allocatedDays}</span></div></div>
    `).join('');

    const renderRows = (list) => list.map(r => `
        <tr>
            <td><strong>${esc(r.leaveTypeName)}</strong><br><small style="color:var(--ems-muted);">#${r.id} • Applied ${fmtDT(r.createdAt)}</small></td>
            <td>${fmtDate(r.startDate)} → ${fmtDate(r.endDate)}</td>
            <td>${r.totalDays} day(s)</td>
            <td>${esc(r.reason)}</td>
            <td>${statusBadge(r.status)}${r.decisionComment ? `<br><small style="color:var(--ems-muted);">${esc(r.decisionComment)}</small>` : ''}</td>
            <td>${r.status === 'Pending' ? `<button class="ems-btn ems-btn-sm ems-btn-danger" data-lcancel="${r.id}">Cancel</button>` : `${esc(r.approvedBy || '—')}${r.decisionAt ? `<br><small style="color:var(--ems-muted);">${fmtDT(r.decisionAt)}</small>` : ''}`}</td>
        </tr>
    `).join('') || '<tr><td colspan="6" class="ems-empty">No leave history records found.</td></tr>';

    el.innerHTML = `
        <div class="ems-kpi-grid">${balCards || '<div class="ems-empty">No leave balances initialized.</div>'}</div>
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-plane-departure"></i> My Leave History (<span id="myLeaveCount">${reqList.length}</span>)</h2>
                <div class="ems-filter-row">
                    <select class="ems-select" id="myLeaveStatusFilter">
                        <option value="">All Statuses</option>
                        <option value="Pending">Pending</option>
                        <option value="Approved">Approved</option>
                        <option value="Rejected">Rejected</option>
                        <option value="Cancelled">Cancelled</option>
                    </select>
                    <button class="ems-btn ems-btn-primary" id="applyLeaveBtn"><i class="fa-solid fa-plus"></i> Apply for Leave</button>
                </div>
            </div>
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr><th>Leave Type</th><th>Dates</th><th>Days</th><th>Reason</th><th>Status</th><th>Action / Reviewer</th></tr></thead><tbody id="myLeaveTbody">${renderRows(reqList)}</tbody></table></div>
        </div>
    `;

    const bindCancel = () => {
        el.querySelectorAll('[data-lcancel]').forEach(b => b.addEventListener('click', async () => {
            const r = await api(`/leaves/${b.getAttribute('data-lcancel')}/cancel`, { method: 'PATCH' });
            toast(r.data?.message || 'Cancelled.', r.ok ? 'success' : 'error');
            if (r.ok) viewMyLeaves(el);
        }));
    };
    bindCancel();

    document.getElementById('myLeaveStatusFilter')?.addEventListener('change', (e) => {
        const st = e.target.value.toLowerCase();
        const filtered = st ? reqList.filter(r => String(r.status || '').toLowerCase() === st) : reqList;
        document.getElementById('myLeaveCount').textContent = String(filtered.length);
        document.getElementById('myLeaveTbody').innerHTML = renderRows(filtered);
        bindCancel();
    });

    document.getElementById('applyLeaveBtn')?.addEventListener('click', () => {
        const opts = state.leaveTypes.map(t => `<option value="${t.id}">${esc(t.name)} (${t.defaultDaysPerYear}d/yr)</option>`).join('');
        const today = localTodayStr();
        openModal('Apply for Leave', `
            <div id="lvErr" class="ems-alert"></div>
            <form id="lvForm">
                <div class="ems-field"><label>Leave Type *</label><select class="ems-select" id="lvType" required>${opts}</select></div>
                <div class="ems-form-grid">
                    <div class="ems-field"><label>Start Date *</label><input class="ems-input" type="date" id="lvStart" value="${today}" required></div>
                    <div class="ems-field"><label>End Date *</label><input class="ems-input" type="date" id="lvEnd" value="${today}" required></div>
                </div>
                <div class="ems-field"><label>Reason *</label><textarea class="ems-textarea" id="lvReason" rows="3" required minlength="5" placeholder="Enter reason for leave (min 5 characters)..."></textarea></div>
                <div class="ems-modal-actions">
                    <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
                    <button type="submit" class="ems-btn ems-btn-primary">Submit Application</button>
                </div>
            </form>
        `, true);
        document.getElementById('lvForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await api('/leaves', { method: 'POST', body: {
                leaveTypeId: Number(document.getElementById('lvType').value),
                startDate: document.getElementById('lvStart').value,
                endDate: document.getElementById('lvEnd').value,
                reason: document.getElementById('lvReason').value.trim()
            }});
            if (r.ok) { closeModal(); toast(r.data?.message || 'Leave applied and saved to history!', 'success'); viewMyLeaves(el); }
            else modalAlert('lvErr', r.data?.message || 'Failed to submit leave request.');
        });
    });
}

// ==================== VIEW: LEAVE APPROVALS ====================
async function viewLeaveApprovals(el) {
    const { ok, data } = await api('/leaves');
    const allLeaves = ok && Array.isArray(data) ? data : [];

    const renderRows = (list) => list.map(r => `
        <tr>
            <td><strong>${esc(r.employeeName)}</strong><br><small style="color:var(--ems-muted);">${esc(r.employeeCode || '')} ${r.departmentName ? '• ' + esc(r.departmentName) : ''}</small></td>
            <td>${esc(r.leaveTypeName)}<br><small style="color:var(--ems-muted);">Applied ${fmtDT(r.createdAt)}</small></td>
            <td>${fmtDate(r.startDate)} → ${fmtDate(r.endDate)} (${r.totalDays}d)</td>
            <td>${esc(r.reason)}</td>
            <td>${statusBadge(r.status)}</td>
            <td>${r.status === 'Pending' ? `
                <div class="ems-filter-row">
                    <button class="ems-btn ems-btn-sm ems-btn-success" data-ldec="${r.id}" data-act="approve">Approve</button>
                    <button class="ems-btn ems-btn-sm ems-btn-danger" data-ldec="${r.id}" data-act="reject">Reject</button>
                </div>` : `${esc(r.approvedBy || '—')}${r.decisionAt ? `<br><small style="color:var(--ems-muted);">${fmtDT(r.decisionAt)}</small>` : ''}`}
            </td>
        </tr>
    `).join('') || '<tr><td colspan="6" class="ems-empty">No leave requests found.</td></tr>';

    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-clipboard-check"></i> Leave Requests &amp; History (<span id="leaveAppCount">${allLeaves.length}</span>)</h2>
                <div class="ems-filter-row">
                    <select class="ems-select" id="leaveAppStatusFilter">
                        <option value="">All Statuses</option>
                        <option value="Pending">Pending</option>
                        <option value="Approved">Approved</option>
                        <option value="Rejected">Rejected</option>
                        <option value="Cancelled">Cancelled</option>
                    </select>
                    <button class="ems-btn ems-btn-sm" id="leaveAppRefreshBtn"><i class="fa-solid fa-rotate"></i> Refresh</button>
                </div>
            </div>
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr><th>Employee</th><th>Type</th><th>Dates</th><th>Reason</th><th>Status</th><th>Decision</th></tr></thead><tbody id="leaveAppTbody">${renderRows(allLeaves)}</tbody></table></div>
        </div>
    `;

    const bindDecisions = () => {
        el.querySelectorAll('[data-ldec]').forEach(b => b.addEventListener('click', async () => {
            const r = await api(`/leaves/${b.getAttribute('data-ldec')}/${b.getAttribute('data-act')}`, { method: 'PATCH', body: { comment: '' } });
            toast(r.data?.message || 'Processed.', r.ok ? 'success' : 'error');
            if (r.ok) viewLeaveApprovals(el);
        }));
    };
    bindDecisions();

    document.getElementById('leaveAppStatusFilter')?.addEventListener('change', (e) => {
        const st = e.target.value.toLowerCase();
        const filtered = st ? allLeaves.filter(r => String(r.status || '').toLowerCase() === st) : allLeaves;
        document.getElementById('leaveAppCount').textContent = String(filtered.length);
        document.getElementById('leaveAppTbody').innerHTML = renderRows(filtered);
        bindDecisions();
    });
    document.getElementById('leaveAppRefreshBtn')?.addEventListener('click', () => viewLeaveApprovals(el));
}

// ==================== VIEW: REPORTS ====================
async function viewReports(el) {
    const deptOpts = state.departments.map(d => `<option value="${d.id}">${esc(d.name)}</option>`).join('');
    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-file-chart-column"></i> Reports &amp; Exports</h2>
                <button class="ems-btn no-print" onclick="window.print()"><i class="fa-solid fa-print"></i> Export PDF (Print)</button>
            </div>
            <div class="ems-toolbar no-print">
                <div class="ems-filter-row">
                    <select class="ems-select" id="repType">
                        <option value="all">All Reports (Employees + Attendance + Leaves)</option>
                        <option value="employees">Employee Report</option>
                        <option value="attendance">Attendance Report</option>
                        <option value="leaves">Leave Report</option>
                    </select>
                    <select class="ems-select" id="repDept"><option value="">All Departments</option>${deptOpts}</select>
                    <select class="ems-select" id="repStatus"><option value="">All Statuses</option></select>
                    <input class="ems-input" type="date" id="repFrom" title="From Date">
                    <input class="ems-input" type="date" id="repTo" title="To Date">
                    <button class="ems-btn" id="repClearBtn"><i class="fa-solid fa-xmark"></i> Clear</button>
                    <button class="ems-btn ems-btn-primary" id="repRunBtn"><i class="fa-solid fa-play"></i> Generate</button>
                    <button class="ems-btn ems-btn-success" id="repCsvBtn"><i class="fa-solid fa-file-csv"></i> Download CSV</button>
                </div>
            </div>
            <div id="repResult"><div class="ems-empty">Loading reports...</div></div>
        </div>
    `;

    const syncStatusOptions = () => {
        const type = document.getElementById('repType').value;
        const stEl = document.getElementById('repStatus');
        const map = {
            all: [],
            employees: ['Active', 'Inactive', 'OnLeave', 'Terminated'],
            attendance: ['Present', 'Late', 'HalfDay', 'OnLeave', 'Absent'],
            leaves: ['Pending', 'Approved', 'Rejected', 'Cancelled']
        };
        const opts = map[type] || [];
        stEl.innerHTML = `<option value="">All Statuses</option>` + opts.map(s => `<option value="${s}">${s}</option>`).join('');
        stEl.disabled = type === 'all';
    };

    const buildQs = (includeStatus = true) => {
        const p = new URLSearchParams();
        const dept = document.getElementById('repDept').value;
        const from = document.getElementById('repFrom').value;
        const to = document.getElementById('repTo').value;
        const st = document.getElementById('repStatus').value;
        if (dept) p.set('departmentId', dept);
        if (from) p.set('from', from);
        if (to) p.set('to', to);
        if (includeStatus && st) p.set('status', st);
        return p.toString();
    };

    const renderSection = (title, res) => {
        if (!res.ok) {
            return `<div class="ems-card" style="margin-top:14px;">
                <div class="ems-card-header"><h3>${esc(title)}</h3></div>
                <div class="ems-alert error">${esc(res.data?.message || `Failed to load ${title}.`)}</div>
            </div>`;
        }
        const rows = res.data?.rows || [];
        const meta = `<p style="font-size:12px;color:var(--ems-muted);margin-bottom:8px;">Report: <strong>${esc(res.data?.report || title)}</strong> • Records: <strong>${res.data?.count ?? rows.length}</strong> • Generated: ${fmtDT(res.data?.generatedAt)}</p>`;
        if (!rows.length) {
            return `<div class="ems-card" style="margin-top:14px;">
                <div class="ems-card-header"><h3>${esc(title)} (0)</h3></div>
                ${meta}
                <div class="ems-empty">No ${esc(title.toLowerCase())} records found for the selected filters. Try clearing date or department filters, or add records first.</div>
            </div>`;
        }
        const cols = Object.keys(rows[0]);
        return `<div class="ems-card" style="margin-top:14px;">
            <div class="ems-card-header"><h3>${esc(title)} (${rows.length})</h3></div>
            ${meta}
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr>${cols.map(c => `<th>${esc(humanizeCol(c))}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${cols.map(c => `<td>${esc(r[c] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
        </div>`;
    };

    const run = async () => {
        const type = document.getElementById('repType').value;
        const target = document.getElementById('repResult');
        target.innerHTML = `<div class="ems-empty"><i class="fa-solid fa-spinner fa-spin"></i> Generating report...</div>`;

        if (type === 'all') {
            const qs = buildQs(false);
            const [eRes, aRes, lRes] = await Promise.all([
                api(`/reports/employees${qs ? '?' + qs : ''}`),
                api(`/reports/attendance${qs ? '?' + qs : ''}`),
                api(`/reports/leaves${qs ? '?' + qs : ''}`)
            ]);
            target.innerHTML =
                renderSection('Employee Report', eRes) +
                renderSection('Attendance Report', aRes) +
                renderSection('Leave Report', lRes);
            return;
        }

        const qs = buildQs(true);
        const res = await api(`/reports/${type}${qs ? '?' + qs : ''}`);
        const titles = { employees: 'Employee Report', attendance: 'Attendance Report', leaves: 'Leave Report' };
        target.innerHTML = renderSection(titles[type] || 'Report', res);
    };

    document.getElementById('repType').addEventListener('change', () => { syncStatusOptions(); run(); });
    ['repDept', 'repStatus', 'repFrom', 'repTo'].forEach(id => document.getElementById(id).addEventListener('change', run));
    document.getElementById('repClearBtn').addEventListener('click', () => {
        document.getElementById('repDept').value = '';
        document.getElementById('repStatus').value = '';
        document.getElementById('repFrom').value = '';
        document.getElementById('repTo').value = '';
        run();
    });
    document.getElementById('repRunBtn').addEventListener('click', run);
    document.getElementById('repCsvBtn').addEventListener('click', () => {
        const type = document.getElementById('repType').value;
        if (type === 'all') {
            const qs = buildQs(false);
            const suffix = qs ? '&' + qs : '';
            downloadCsv(`/reports/employees?format=csv${suffix}`, 'employees_report.csv');
            setTimeout(() => downloadCsv(`/reports/attendance?format=csv${suffix}`, 'attendance_report.csv'), 250);
            setTimeout(() => downloadCsv(`/reports/leaves?format=csv${suffix}`, 'leaves_report.csv'), 500);
            return;
        }
        const qs = buildQs(true);
        downloadCsv(`/reports/${type}?format=csv${qs ? '&' + qs : ''}`, `${type}_report.csv`);
    });
    syncStatusOptions();
    run();
}

// ==================== VIEW: USER ACCOUNTS ====================
async function viewUsers(el) {
    const { ok, data } = await api('/admin/users');
    if (!ok) { el.innerHTML = `<div class="ems-card">Failed to load users.</div>`; return; }
    const rows = (data || []).map(u => `
        <tr>
            <td><strong>#${u.id}</strong></td>
            <td><strong>${esc(u.username)}</strong><br><small style="color:var(--ems-muted);">${esc(u.fullName || '')} ${u.email ? '• ' + esc(u.email) : ''}</small></td>
            <td>${(u.roles || [u.role]).map(r => `<span class="ems-badge badge-indigo">${esc(r)}</span>`).join(' ')}</td>
            <td>${u.isLocked ? statusBadge('Locked') : statusBadge(u.isActive ? 'Active' : 'Inactive')}</td>
            <td>${fmtDT(u.lastLoginAt)}</td>
            <td>
                <div class="ems-filter-row">
                    <button class="ems-btn ems-btn-sm" data-urole="${u.id}" title="Assign Roles"><i class="fa-solid fa-user-shield"></i></button>
                    <button class="ems-btn ems-btn-sm" data-ureset="${u.id}" title="Reset Password"><i class="fa-solid fa-key"></i></button>
                    ${u.isLocked ? `<button class="ems-btn ems-btn-sm ems-btn-warn" data-uunlock="${u.id}" title="Unlock"><i class="fa-solid fa-lock-open"></i></button>` : ''}
                    ${u.id !== state.user.id ? `<button class="ems-btn ems-btn-sm ${u.isActive ? 'ems-btn-danger' : 'ems-btn-success'}" data-utoggle="${u.id}" data-active="${!u.isActive}"><i class="fa-solid ${u.isActive ? 'fa-ban' : 'fa-check'}"></i></button>` : ''}
                </div>
            </td>
        </tr>
    `).join('');

    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-users-gear"></i> User Accounts (${data.length})</h2>
                <div class="ems-filter-row">
                    <button class="ems-btn" id="cleanupSessBtn"><i class="fa-solid fa-broom"></i> Purge Expired Sessions</button>
                    <button class="ems-btn ems-btn-primary" id="addUserBtn"><i class="fa-solid fa-user-plus"></i> Add User</button>
                </div>
            </div>
            <div class="ems-table-wrap"><table class="ems-table"><thead><tr><th>ID</th><th>User</th><th>Roles</th><th>Status</th><th>Last Login</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>
        </div>
    `;

    document.getElementById('cleanupSessBtn')?.addEventListener('click', async () => {
        const r = await api('/admin/sessions/cleanup', { method: 'POST' });
        toast(r.data?.message || 'Done.', r.ok ? 'success' : 'error');
    });
    document.getElementById('addUserBtn')?.addEventListener('click', () => {
        const roleOpts = state.roles.map(r => `<option value="${esc(r.name)}">${esc(r.name)}</option>`).join('');
        openModal('Add User Account', `
            <div id="uErr" class="ems-alert"></div>
            <form id="uForm">
                <div class="ems-form-grid">
                    <div class="ems-field"><label>Username *</label><input class="ems-input" id="uName" required></div>
                    <div class="ems-field"><label>Full Name</label><input class="ems-input" id="uFull"></div>
                </div>
                <div class="ems-form-grid">
                    <div class="ems-field"><label>Email</label><input class="ems-input" type="email" id="uEmail"></div>
                    <div class="ems-field"><label>Role *</label><select class="ems-select" id="uRole">${roleOpts}</select></div>
                </div>
                <div class="ems-field"><label>Password * (letter + number, min 6)</label><input class="ems-input" type="password" id="uPwd" required></div>
                <div class="ems-modal-actions">
                    <button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button>
                    <button type="submit" class="ems-btn ems-btn-primary">Save User</button>
                </div>
            </form>
        `, true);
        document.getElementById('uForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await api('/admin/users', { method: 'POST', body: {
                username: document.getElementById('uName').value.trim(),
                fullName: document.getElementById('uFull').value.trim() || null,
                email: document.getElementById('uEmail').value.trim() || null,
                role: document.getElementById('uRole').value,
                password: document.getElementById('uPwd').value,
                confirmPassword: document.getElementById('uPwd').value
            }});
            if (r.ok) { closeModal(); toast(r.data?.message || 'Created!', 'success'); viewUsers(el); }
            else modalAlert('uErr', r.data?.message || 'Failed.');
        });
    });

    el.querySelectorAll('[data-ureset]').forEach(b => b.addEventListener('click', () => {
        const uid = Number(b.getAttribute('data-ureset'));
        openModal('Reset User Password', `
            <div id="rpErr" class="ems-alert"></div>
            <form id="rpForm">
                <div class="ems-field"><label>New Password * (letter + number, min 6)</label><input class="ems-input" type="password" id="rpPwd" required></div>
                <div class="ems-modal-actions"><button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button><button type="submit" class="ems-btn ems-btn-primary">Reset Password</button></div>
            </form>
        `, true);
        document.getElementById('rpForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await api(`/admin/users/${uid}/reset-password`, { method: 'PATCH', body: { newPassword: document.getElementById('rpPwd').value } });
            if (r.ok) { closeModal(); toast(r.data?.message || 'Reset done!', 'success'); viewUsers(el); }
            else modalAlert('rpErr', r.data?.message || 'Failed.');
        });
    }));

    el.querySelectorAll('[data-urole]').forEach(b => b.addEventListener('click', () => {
        const u = data.find(x => x.id === Number(b.getAttribute('data-urole')));
        const checks = state.roles.map(r => `<label class="perm-item"><input type="checkbox" value="${r.id}" ${(u.roleIds || []).includes(r.id) ? 'checked' : ''}><span><strong>${esc(r.name)}</strong><small>${esc(r.description || '')}</small></span></label>`).join('');
        openModal(`Assign Roles — ${esc(u.username)}`, `
            <div class="perm-grid">${checks}</div>
            <div class="ems-modal-actions"><button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button><button type="button" class="ems-btn ems-btn-primary" id="saveURBtn">Save Roles</button></div>
        `, true);
        document.getElementById('saveURBtn')?.addEventListener('click', async () => {
            const roleIds = Array.from(document.querySelectorAll('.perm-grid input:checked')).map(i => Number(i.value));
            const r = await api(`/users/${u.id}/roles`, { method: 'PUT', body: { roleIds } });
            toast(r.data?.message || 'Updated.', r.ok ? 'success' : 'error');
            if (r.ok) { closeModal(); viewUsers(el); }
        });
    }));

    el.querySelectorAll('[data-uunlock]').forEach(b => b.addEventListener('click', async () => {
        const r = await api(`/admin/users/${b.getAttribute('data-uunlock')}/unlock`, { method: 'PATCH' });
        toast(r.data?.message || 'Unlocked.', r.ok ? 'success' : 'error');
        if (r.ok) viewUsers(el);
    }));

    el.querySelectorAll('[data-utoggle]').forEach(b => b.addEventListener('click', async () => {
        const r = await api(`/admin/users/${b.getAttribute('data-utoggle')}`, { method: 'PUT', body: { isActive: b.getAttribute('data-active') === 'true' } });
        toast(r.data?.message || 'Updated.', r.ok ? 'success' : 'error');
        if (r.ok) viewUsers(el);
    }));
}

// ==================== VIEW: ROLES & PERMISSIONS ====================
async function viewRoles(el) {
    const [rRes, pRes] = await Promise.all([api('/roles'), api('/permissions')]);
    state.roles = rRes.data || [];
    state.permissions = pRes.data || [];

    const cards = state.roles.map(r => {
        const assignedIds = new Set((r.permissions || []).map(p => p.id));
        const checks = state.permissions.map(p => `
            <label class="perm-item">
                <input type="checkbox" data-role-id="${r.id}" value="${p.id}" ${assignedIds.has(p.id) ? 'checked' : ''} ${r.name === 'Super Admin' ? 'disabled' : ''}>
                <span><strong>${esc(p.name)}</strong><small>${esc(p.description || p.category)}</small></span>
            </label>
        `).join('');
        return `
            <div class="ems-card">
                <div class="ems-card-header">
                    <h3><i class="fa-solid fa-user-shield"></i> ${esc(r.name)} <span class="ems-badge badge-indigo">${r.userCount} user(s)</span></h3>
                    ${r.name !== 'Super Admin' ? `<button class="ems-btn ems-btn-primary ems-btn-sm" data-save-role="${r.id}">Save Permissions</button>` : '<span class="ems-badge badge-green">All Permissions Locked</span>'}
                </div>
                <p style="font-size:12.5px;color:var(--ems-muted);margin-bottom:8px;">${esc(r.description || '')}</p>
                <div class="perm-grid">${checks}</div>
            </div>
        `;
    }).join('');

    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-shield-halved"></i> Dynamic Roles &amp; Permissions</h2>
                <button class="ems-btn ems-btn-primary" id="addRoleBtn"><i class="fa-solid fa-plus"></i> Create Role</button>
            </div>
        </div>
        ${cards}
    `;

    document.getElementById('addRoleBtn')?.addEventListener('click', () => {
        openModal('Create Custom Role', `
            <div id="roleErr" class="ems-alert"></div>
            <form id="roleForm">
                <div class="ems-field"><label>Role Name *</label><input class="ems-input" id="rName" required></div>
                <div class="ems-field"><label>Description</label><textarea class="ems-textarea" id="rDesc" rows="2"></textarea></div>
                <div class="ems-modal-actions"><button type="button" class="ems-btn" onclick="window.__emsCloseModal()">Cancel</button><button type="submit" class="ems-btn ems-btn-primary">Create</button></div>
            </form>
        `, true);
        document.getElementById('roleForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await api('/roles', { method: 'POST', body: { name: document.getElementById('rName').value.trim(), description: document.getElementById('rDesc').value.trim() || null } });
            if (r.ok) { closeModal(); toast('Role created!', 'success'); viewRoles(el); }
            else modalAlert('roleErr', r.data?.message || 'Failed.');
        });
    });

    el.querySelectorAll('[data-save-role]').forEach(b => b.addEventListener('click', async () => {
        const rid = Number(b.getAttribute('data-save-role'));
        const permissionIds = Array.from(el.querySelectorAll(`input[data-role-id="${rid}"]:checked`)).map(i => Number(i.value));
        const r = await api(`/roles/${rid}/permissions`, { method: 'PUT', body: { permissionIds } });
        toast(r.data?.message || 'Saved.', r.ok ? 'success' : 'error');
    }));
}

// ==================== VIEW: AUDIT LOGS ====================
async function viewAuditLogs(el) {
    const { ok, data } = await api('/admin/audit-logs?limit=500');
    const lines = (data || []).map(l => {
        const act = String(l.action || '');
        const cls = /FAIL|LOCK|BLOCK|REVOKE|DEACTIVAT|REJECT/.test(act) ? 'ems-log-warn' : 'ems-log-ok';
        return `<div class="ems-log-line"><span class="ems-log-time">[${esc(fmtDT(l.createdAt))}]</span> <span class="ems-log-tag">[${esc(act)}]</span> <span class="${cls}">${esc(l.username)}: ${esc(l.details)}</span> <span class="ems-log-time">(${esc(l.ipAddress)})</span></div>`;
    }).join('');
    el.innerHTML = `
        <div class="ems-card">
            <div class="ems-card-header">
                <h2><i class="fa-solid fa-terminal"></i> Immutable Security Audit Trail (${(data || []).length})</h2>
                <button class="ems-btn" id="refAuditBtn"><i class="fa-solid fa-rotate"></i> Refresh</button>
            </div>
            <div class="ems-terminal" style="max-height:560px;">${lines || '<div class="ems-empty">No logs recorded yet.</div>'}</div>
        </div>
    `;
    document.getElementById('refAuditBtn')?.addEventListener('click', () => viewAuditLogs(el));
}

// ==================== VIEW: PROFILE & SECURITY ====================
async function viewProfile(el) {
    const [sessRes, actRes] = await Promise.all([api('/auth/sessions'), api('/auth/activity')]);
    const sessionsHtml = (sessRes.data || []).map(s => `
        <div style="display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-radius:10px;background:rgba(255,255,255,0.05);margin-bottom:8px;gap:10px;flex-wrap:wrap;">
            <div><strong>${s.isCurrent ? 'Current Session' : 'Other Device'}</strong> ${s.isCurrent ? '<span class="ems-badge badge-green">THIS DEVICE</span>' : ''}<br><small style="color:var(--ems-muted);">IP: ${esc(s.ipAddress)} • Expires: ${fmtDT(s.expiresAt)}</small></div>
            <button class="ems-btn ems-btn-sm ems-btn-danger" data-rev="${s.id}" data-cur="${s.isCurrent}">${s.isCurrent ? 'Sign Out' : 'Revoke'}</button>
        </div>
    `).join('') || '<div class="ems-empty">No active sessions.</div>';

    const actHtml = (actRes.data || []).map(a => `<div class="ems-log-line"><span class="ems-log-time">[${esc(fmtDT(a.createdAt))}]</span> <span class="ems-log-tag">[${esc(a.action)}]</span> ${esc(a.details || '')}</div>`).join('');

    el.innerHTML = `
        <div class="ems-grid-2">
            <div class="ems-card">
                <div class="ems-card-header"><h3><i class="fa-solid fa-user"></i> Personal Profile</h3></div>
                <div id="profMsg" class="ems-alert"></div>
                <form id="profForm">
                    <div class="ems-field"><label>Username</label><input class="ems-input" value="${esc(state.user.username)}" disabled></div>
                    <div class="ems-field"><label>Full Name</label><input class="ems-input" id="pName" value="${esc(state.user.fullName || '')}"></div>
                    <div class="ems-field"><label>Email</label><input class="ems-input" type="email" id="pEmail" value="${esc(state.user.email || '')}"></div>
                    <label style="display:flex;gap:8px;font-size:13px;margin:6px 0;"><input type="checkbox" id="pAlerts" ${state.user.loginAlertsEnabled !== false ? 'checked' : ''}> Enable Login Alerts</label>
                    <label style="display:flex;gap:8px;font-size:13px;margin:6px 0 12px;"><input type="checkbox" id="p2fa" ${state.user.twoFactorEnabled ? 'checked' : ''}> 2FA Preference</label>
                    <button type="submit" class="ems-btn ems-btn-primary">Save Profile</button>
                </form>
            </div>
            <div class="ems-card">
                <div class="ems-card-header"><h3><i class="fa-solid fa-key"></i> Change Password</h3></div>
                <div id="cpMsg" class="ems-alert"></div>
                <form id="cpForm">
                    <div class="ems-field"><label>Current Password</label><input class="ems-input" type="password" id="cpOld" required></div>
                    <div class="ems-field"><label>New Password (letter + number, min 6)</label><input class="ems-input" type="password" id="cpNew" required></div>
                    <div class="ems-field"><label>Confirm New Password</label><input class="ems-input" type="password" id="cpConf" required></div>
                    <button type="submit" class="ems-btn ems-btn-success">Update Password</button>
                </form>
            </div>
        </div>
        <div class="ems-grid-2">
            <div class="ems-card"><div class="ems-card-header"><h3><i class="fa-solid fa-laptop"></i> Active Sessions</h3></div>${sessionsHtml}</div>
            <div class="ems-card"><div class="ems-card-header"><h3><i class="fa-solid fa-clock-rotate-left"></i> My Recent Activity</h3></div><div class="ems-terminal" style="max-height:260px;">${actHtml || '<div class="ems-empty">No activity.</div>'}</div></div>
        </div>
    `;

    document.getElementById('profForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const r = await api('/auth/preferences', { method: 'PATCH', body: {
            fullName: document.getElementById('pName').value.trim(),
            email: document.getElementById('pEmail').value.trim(),
            loginAlertsEnabled: document.getElementById('pAlerts').checked,
            twoFactorEnabled: document.getElementById('p2fa').checked
        }});
        if (r.ok) {
            state.user.fullName = r.data.fullName; state.user.email = r.data.email;
            state.user.loginAlertsEnabled = r.data.loginAlertsEnabled; state.user.twoFactorEnabled = r.data.twoFactorEnabled;
            modalAlert('profMsg', 'Profile & preferences saved!', 'success');
            toast('Profile updated.', 'success');
        } else modalAlert('profMsg', r.data?.message || 'Failed.');
    });

    document.getElementById('cpForm')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const r = await api('/auth/change-password', { method: 'POST', body: {
            currentPassword: document.getElementById('cpOld').value,
            newPassword: document.getElementById('cpNew').value,
            confirmPassword: document.getElementById('cpConf').value
        }});
        if (r.ok) { modalAlert('cpMsg', r.data?.message || 'Updated!', 'success'); e.target.reset(); toast('Password changed & other sessions revoked.', 'success'); }
        else modalAlert('cpMsg', r.data?.message || 'Failed.');
    });

    el.querySelectorAll('[data-rev]').forEach(b => b.addEventListener('click', async () => {
        const isCur = b.getAttribute('data-cur') === 'true';
        const r = await api(`/auth/sessions/${b.getAttribute('data-rev')}`, { method: 'DELETE' });
        if (r.ok) {
            if (isCur) await revokeAndRedirect('logout');
            else { toast('Session revoked.', 'success'); viewProfile(el); }
        }
    }));
}

// ==================== BOOTSTRAP ====================
async function boot() {
    if (isBrowserBackForward()) {
        await revokeAndRedirect('back_forward');
        return;
    }

    try {
        const { ok, data } = await api('/auth/me');
        if (!ok || !data?.user) {
            await revokeAndRedirect('expired');
            return;
        }
        state.user = data.user;
        sessionStorage.setItem(SESSION_KEYS.user, JSON.stringify(state.user));

        // Guard admin.html / hr.html strictly by server-verified role
        if (PAGE_ROLE === 'admin' && !hasPerm('ManageUsers') && !hasPerm('ManageRoles') && state.user.role !== 'Super Admin') {
            window.location.replace(data.user.dashboard || 'user.html');
            return;
        }
        if (PAGE_ROLE === 'hr' && !hasPerm('ViewEmployees') && !hasPerm('ApproveLeave') && state.user.role !== 'Super Admin') {
            window.location.replace('user.html');
            return;
        }

        document.body.classList.remove('auth-checking');
        renderShell();
        await Promise.all([preloadRefData(), renderView('dashboard')]);

        ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(ev => {
            document.addEventListener(ev, () => {
                const m = document.getElementById('emsModalBackdrop');
                if (!m || m.hidden) resetIdle();
            }, { passive: true });
        });
        resetIdle();
    } catch {
        if (!state.revoking) {
            window.location.replace('index.html?reason=expired');
        }
    }
}

boot();
