// Consolidated Vercel Serverless Function: /api/(dashboard|employees|departments|roles|permissions|users|attendance|leaves|reports|openapi)/*
// Keeps total serverless functions = 4 (well within Vercel Hobby 12-function limit).
const {
    SYSTEM_ROLES,
    authenticate,
    hashPassword,
    normalizeRoleName,
    isValidEmail,
    cleanOptional,
    validatePasswordPolicy,
    escapeCsvCell,
    generateNextEmployeeCode,
    ensureLeaveBalancesForEmployee,
    getStore,
    writeAudit,
    setSecurityHeaders,
    getClientIp
} = require('./_store');

function mapEmployee(store, e) {
    const dept = store.departments.find(d => d.id === e.departmentId);
    const desig = e.designationId ? store.designations.find(d => d.id === e.designationId) : null;
    const user = e.userId ? store.users.find(u => u.id === e.userId) : null;
    return {
        id: e.id,
        employeeCode: e.employeeCode,
        fullName: e.fullName,
        email: e.email,
        phone: e.phone,
        address: e.address,
        departmentId: e.departmentId,
        departmentName: dept ? dept.name : 'Unassigned',
        designationId: e.designationId,
        designationTitle: desig ? desig.title : null,
        userId: e.userId,
        username: user ? user.username : null,
        joiningDate: e.joiningDate,
        employmentStatus: e.employmentStatus,
        isActive: Boolean(e.isActive),
        createdAt: e.createdAt
    };
}

function mapRole(store, r) {
    const perms = store.permissions
        .filter(p => (r.permissionIds || []).includes(p.id))
        .map(p => ({ id: p.id, name: p.name, category: p.category, description: p.description }));
    const userCount = store.users.filter(u => (u.roleIds || []).includes(r.id)).length;
    return {
        id: r.id,
        name: r.name,
        description: r.description,
        isSystem: Boolean(r.isSystem),
        userCount,
        permissions: perms
    };
}

function calcWorkingDays(startStr, endStr) {
    const s = new Date(startStr + 'T00:00:00Z');
    const e = new Date(endStr + 'T00:00:00Z');
    if (e < s) return 0;
    let workingDays = 0;
    let totalDays = 0;
    for (let d = new Date(s); d <= e; d.setUTCDate(d.getUTCDate() + 1)) {
        totalDays++;
        const dow = d.getUTCDay();
        if (dow !== 0 && dow !== 6) workingDays++;
    }
    return workingDays > 0 ? workingDays : totalDays;
}

function resolveEmployeeMeta(store, empId, fallback = {}) {
    const emp = store.employees.find(e => e.id === empId);
    const dept = emp ? store.departments.find(d => d.id === emp.departmentId) : null;
    return {
        employeeName: emp ? emp.fullName : (fallback.employeeName || 'Employee'),
        employeeCode: emp ? emp.employeeCode : (fallback.employeeCode || '—'),
        departmentId: emp ? emp.departmentId : (fallback.departmentId || null),
        departmentName: dept ? dept.name : (fallback.departmentName || '—')
    };
}

module.exports = async (req, res) => {
    setSecurityHeaders(res, 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    if (req.method === 'OPTIONS') return res.status(200).end();

    const resource = String(req.query?.resource || '').toLowerCase();
    const sub = String(req.query?.sub || '').toLowerCase();
    const action = String(req.query?.action || '').toLowerCase();
    const id = Number(req.query?.id || 0);
    const store = getStore();
    const ip = getClientIp(req);

    // Public discovery endpoint
    if (resource === 'openapi') {
        return res.status(200).json({
            title: 'Hello Buddy — Employee & Access Management System API',
            version: '2.0.0',
            backend: 'Vercel Serverless Functions (Cloud Memory Store)',
            auth: 'Bearer HMAC-SHA256 signed session token',
            note: 'For permanent SQL Server persistence, run the ASP.NET Core 10 backend via start-backend.bat.'
        });
    }

    const auth = authenticate(req);
    if (!auth) return res.status(401).json({ message: 'Authentication required. Please sign in again.' });

    const todayStr = new Date().toISOString().slice(0, 10);
    const curYear = new Date().getUTCFullYear();
    const deptScoped = auth.isDepartmentManager && !auth.isSuperAdmin && !auth.isHrManager && Boolean(auth.employeeDepartmentId);

    // ==================== DASHBOARD ====================
    if (resource === 'dashboard') {
        if (req.method !== 'GET') return res.status(405).json({ message: 'Method Not Allowed' });

        if (sub === 'admin') {
            if (!auth.hasPermission('ManageUsers') && !auth.hasPermission('ViewAuditLogs') && !auth.hasPermission('ManageRoles')) {
                return res.status(403).json({ message: 'Forbidden. Admin dashboard access required.' });
            }
            const now = Date.now();
            const totalEmployees = store.employees.length;
            const activeEmployees = store.employees.filter(e => e.isActive).length;
            const todayAtt = store.attendance.filter(a => a.workDate === todayStr);
            const todayPresent = todayAtt.filter(a => ['Present', 'Late', 'HalfDay'].includes(a.status)).length;
            const todayLate = todayAtt.filter(a => a.status === 'Late').length;
            const departmentBreakdown = store.departments
                .filter(d => d.isActive)
                .map(d => ({ name: d.name, code: d.code, count: store.employees.filter(e => e.departmentId === d.id && e.isActive).length }))
                .sort((a, b) => b.count - a.count);

            return res.status(200).json({
                database: 'Cloud Memory (Vercel)',
                server: 'Vercel Serverless',
                totalEmployees,
                activeEmployees,
                inactiveEmployees: totalEmployees - activeEmployees,
                totalDepartments: store.departments.filter(d => d.isActive).length,
                totalUsers: store.users.length,
                activeSessions: store.sessions.filter(s => !s.isRevoked && new Date(s.expiresAt).getTime() > now).length,
                lockedUsers: store.users.filter(u => u.lockoutUntil && new Date(u.lockoutUntil).getTime() > now).length,
                pendingLeaves: store.leaveRequests.filter(r => r.status === 'Pending').length,
                pendingCorrections: store.attendanceCorrections.filter(c => c.status === 'Pending').length,
                todayAttendance: { date: todayStr, present: todayPresent, late: todayLate, absent: Math.max(0, activeEmployees - todayPresent) },
                departmentBreakdown,
                recentAuditLogs: store.auditLogs.slice(0, 12)
            });
        }

        if (sub === 'hr') {
            if (!auth.hasPermission('ViewEmployees') && !auth.hasPermission('ApproveLeave') && !auth.hasPermission('ViewAttendance')) {
                return res.status(403).json({ message: 'Forbidden. HR dashboard access required.' });
            }
            const emps = deptScoped
                ? store.employees.filter(e => e.departmentId === auth.employeeDepartmentId)
                : store.employees;
            const empIds = new Set(emps.map(e => e.id));
            const attToday = store.attendance.filter(a => a.workDate === todayStr && empIds.has(a.employeeId));
            return res.status(200).json({
                scope: deptScoped ? 'Department' : 'Organization',
                totalEmployees: emps.length,
                activeEmployees: emps.filter(e => e.isActive).length,
                inactiveEmployees: emps.filter(e => !e.isActive).length,
                totalDepartments: store.departments.filter(d => d.isActive).length,
                presentToday: attToday.filter(a => ['Present', 'Late', 'HalfDay'].includes(a.status)).length,
                lateToday: attToday.filter(a => a.status === 'Late').length,
                pendingLeaves: store.leaveRequests.filter(r => r.status === 'Pending' && empIds.has(r.employeeId)).length,
                pendingCorrections: store.attendanceCorrections.filter(c => c.status === 'Pending' && empIds.has(c.employeeId)).length,
                departments: store.departments.filter(d => d.isActive).map(d => ({
                    id: d.id, name: d.name, code: d.code,
                    employeeCount: store.employees.filter(e => e.departmentId === d.id && e.isActive).length
                }))
            });
        }

        if (sub === 'employee') {
            const emp = auth.employeeId ? store.employees.find(e => e.id === auth.employeeId) : null;
            let employeeDto = null;
            let todayAttendance = null;
            let monthPresentDays = 0;
            let pendingLeaves = 0;
            let approvedLeaves = 0;
            let leaveBalances = [];

            if (emp) {
                const dept = store.departments.find(d => d.id === emp.departmentId);
                const desig = emp.designationId ? store.designations.find(d => d.id === emp.designationId) : null;
                employeeDto = {
                    id: emp.id, employeeCode: emp.employeeCode, fullName: emp.fullName,
                    email: emp.email, phone: emp.phone, address: emp.address,
                    joiningDate: emp.joiningDate, employmentStatus: emp.employmentStatus,
                    departmentName: dept ? dept.name : 'Unassigned',
                    designationTitle: desig ? desig.title : null
                };
                todayAttendance = store.attendance.find(a => a.employeeId === emp.id && a.workDate === todayStr) || null;
                const monthPrefix = todayStr.slice(0, 7);
                monthPresentDays = store.attendance.filter(a => a.employeeId === emp.id && String(a.workDate).startsWith(monthPrefix)).length;
                ensureLeaveBalancesForEmployee(store, emp.id, curYear);
                leaveBalances = store.leaveBalances
                    .filter(b => b.employeeId === emp.id && b.year === curYear)
                    .map(b => {
                        const lt = store.leaveTypes.find(t => t.id === b.leaveTypeId);
                        return {
                            leaveType: lt ? lt.name : 'Leave',
                            allocated: b.allocatedDays,
                            used: b.usedDays,
                            remaining: b.allocatedDays - b.usedDays
                        };
                    });
                pendingLeaves = store.leaveRequests.filter(r => r.employeeId === emp.id && r.status === 'Pending').length;
                approvedLeaves = store.leaveRequests.filter(r => r.employeeId === emp.id && r.status === 'Approved' && String(r.startDate).startsWith(String(curYear))).length;
            }

            const now = Date.now();
            return res.status(200).json({
                employee: employeeDto,
                todayAttendance,
                monthPresentDays,
                pendingLeaves,
                approvedLeaves,
                activeSessions: store.sessions.filter(s => s.userId === auth.userId && !s.isRevoked && new Date(s.expiresAt).getTime() > now).length,
                leaveBalances
            });
        }

        return res.status(404).json({ message: 'Dashboard endpoint not found.' });
    }

    // ==================== DEPARTMENTS & DESIGNATIONS ====================
    if (resource === 'departments') {
        if (sub === 'designations') {
            if (req.method === 'GET') {
                return res.status(200).json(store.designations.filter(d => d.isActive).map(d => {
                    const dept = d.departmentId ? store.departments.find(x => x.id === d.departmentId) : null;
                    return { ...d, departmentName: dept ? dept.name : null };
                }));
            }
            if (req.method === 'POST') {
                if (!auth.hasPermission('ManageDepartments')) return res.status(403).json({ message: 'Forbidden.' });
                const { title, departmentId, level } = req.body || {};
                const cleanTitle = cleanOptional(title, 100);
                if (!cleanTitle) return res.status(400).json({ message: 'Designation title is required.' });
                const desig = {
                    id: store.nextDesignationId++,
                    title: cleanTitle,
                    departmentId: departmentId ? Number(departmentId) : null,
                    level: cleanOptional(level, 40),
                    isActive: true,
                    createdAt: new Date().toISOString()
                };
                store.designations.push(desig);
                writeAudit(auth.userId, auth.username, 'CREATE_DESIGNATION', `Created designation '${cleanTitle}'.`, ip, 'Designation', desig.id);
                return res.status(201).json({ message: 'Designation created!', item: desig });
            }
            return res.status(405).json({ message: 'Method Not Allowed' });
        }

        if (req.method === 'GET' && !id) {
            const includeInactive = String(req.query?.includeInactive || '').toLowerCase() === 'true';
            const list = store.departments
                .filter(d => includeInactive || d.isActive)
                .map(d => {
                    const mgr = d.managerUserId ? store.users.find(u => u.id === d.managerUserId) : null;
                    return {
                        id: d.id, name: d.name, code: d.code, description: d.description,
                        managerUserId: d.managerUserId,
                        managerName: mgr ? (mgr.fullName || mgr.username) : null,
                        employeeCount: store.employees.filter(e => e.departmentId === d.id && e.isActive).length,
                        totalEmployeeCount: store.employees.filter(e => e.departmentId === d.id).length,
                        isActive: Boolean(d.isActive),
                        createdAt: d.createdAt
                    };
                });
            return res.status(200).json(list);
        }

        if (req.method === 'GET' && id) {
            const d = store.departments.find(x => x.id === id);
            if (!d) return res.status(404).json({ message: 'Department not found.' });
            return res.status(200).json(d);
        }

        if (req.method === 'POST') {
            if (!auth.hasPermission('ManageDepartments')) return res.status(403).json({ message: 'Forbidden.' });
            const { name, code, description } = req.body || {};
            const cleanName = cleanOptional(name, 100);
            const cleanCode = cleanOptional(code, 20)?.toUpperCase();
            if (!cleanName || !cleanCode) return res.status(400).json({ message: 'Name and code are required.' });
            if (store.departments.some(d => d.code.toUpperCase() === cleanCode)) {
                return res.status(409).json({ message: `Department code '${cleanCode}' already exists.` });
            }
            const dept = {
                id: store.nextDepartmentId++, name: cleanName, code: cleanCode,
                description: cleanOptional(description, 300), managerUserId: null,
                isActive: true, createdAt: new Date().toISOString()
            };
            store.departments.push(dept);
            writeAudit(auth.userId, auth.username, 'CREATE_DEPARTMENT', `Created department '${cleanName}' (${cleanCode}).`, ip, 'Department', dept.id);
            return res.status(201).json({ message: `Department '${cleanName}' created!`, department: dept });
        }

        if (req.method === 'PUT' && id) {
            if (!auth.hasPermission('ManageDepartments')) return res.status(403).json({ message: 'Forbidden.' });
            const dept = store.departments.find(d => d.id === id);
            if (!dept) return res.status(404).json({ message: 'Department not found.' });
            const { name, code, description, isActive } = req.body || {};
            if (name) dept.name = cleanOptional(name, 100);
            if (code) dept.code = cleanOptional(code, 20).toUpperCase();
            if (description !== undefined) dept.description = cleanOptional(description, 300);
            if (typeof isActive === 'boolean') dept.isActive = isActive;
            writeAudit(auth.userId, auth.username, 'UPDATE_DEPARTMENT', `Updated department '${dept.name}'.`, ip, 'Department', dept.id);
            return res.status(200).json({ message: `Department '${dept.name}' updated.`, department: dept });
        }

        if (req.method === 'DELETE' && id) {
            if (!auth.hasPermission('ManageDepartments')) return res.status(403).json({ message: 'Forbidden.' });
            const dept = store.departments.find(d => d.id === id);
            if (!dept) return res.status(404).json({ message: 'Department not found.' });
            dept.isActive = false;
            writeAudit(auth.userId, auth.username, 'DEACTIVATE_DEPARTMENT', `Deactivated department '${dept.name}'.`, ip, 'Department', dept.id);
            return res.status(200).json({ message: `Department '${dept.name}' deactivated.` });
        }

        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    // ==================== EMPLOYEES ====================
    if (resource === 'employees') {
        if (req.method === 'GET' && !id) {
            if (!auth.hasPermission('ViewEmployees') && !auth.hasPermission('CreateEmployee') && !auth.hasPermission('UpdateEmployee')) {
                return res.status(403).json({ message: 'Forbidden. Missing ViewEmployees permission.' });
            }
            let list = store.employees.slice();
            if (deptScoped) list = list.filter(e => e.departmentId === auth.employeeDepartmentId);

            const search = String(req.query?.search || '').trim().toLowerCase();
            const deptId = req.query?.departmentId ? Number(req.query.departmentId) : null;
            const status = String(req.query?.status || '').trim().toLowerCase();

            if (search) {
                list = list.filter(e =>
                    e.fullName.toLowerCase().includes(search) ||
                    e.employeeCode.toLowerCase().includes(search) ||
                    e.email.toLowerCase().includes(search)
                );
            }
            if (deptId) list = list.filter(e => e.departmentId === deptId);
            if (status === 'active') list = list.filter(e => e.isActive);
            else if (status === 'inactive') list = list.filter(e => !e.isActive);

            list.sort((a, b) => b.id - a.id);
            const page = Math.max(1, Number(req.query?.page) || 1);
            const pageSize = Math.min(100, Math.max(1, Number(req.query?.pageSize) || 12));
            const total = list.length;
            const totalPages = Math.max(1, Math.ceil(total / pageSize));
            const items = list.slice((page - 1) * pageSize, page * pageSize).map(e => mapEmployee(store, e));

            return res.status(200).json({ items, total, page, pageSize, totalPages });
        }

        if (req.method === 'GET' && id) {
            if (!auth.hasPermission('ViewEmployees')) return res.status(403).json({ message: 'Forbidden.' });
            const emp = store.employees.find(e => e.id === id);
            if (!emp) return res.status(404).json({ message: 'Employee not found.' });
            return res.status(200).json(mapEmployee(store, emp));
        }

        if (req.method === 'POST') {
            if (!auth.hasPermission('CreateEmployee')) return res.status(403).json({ message: 'Forbidden.' });
            const b = req.body || {};
            const fullName = cleanOptional(b.fullName, 120);
            const email = cleanOptional(b.email, 150);
            if (!fullName || !email || !isValidEmail(email)) return res.status(400).json({ message: 'Valid full name and email are required.' });
            if (store.employees.some(e => e.email.toLowerCase() === email.toLowerCase())) {
                return res.status(409).json({ message: `Employee email '${email}' already exists.` });
            }
            const deptId = Number(b.departmentId);
            if (!store.departments.some(d => d.id === deptId)) return res.status(400).json({ message: 'Invalid department.' });

            let linkedUserId = null;
            if (b.createUserAccount) {
                const uname = cleanOptional(b.username, 100);
                if (!uname || uname.length < 3) return res.status(400).json({ message: 'Username must be at least 3 characters.' });
                if (store.users.some(u => u.username.toLowerCase() === uname.toLowerCase())) {
                    return res.status(409).json({ message: `Username '${uname}' already exists.` });
                }
                const pwdErr = validatePasswordPolicy(b.password);
                if (pwdErr) return res.status(400).json({ message: pwdErr });
                const rName = normalizeRoleName(b.roleName || SYSTEM_ROLES.EMPLOYEE);
                if (rName === SYSTEM_ROLES.SUPER_ADMIN && !auth.isSuperAdmin) {
                    return res.status(403).json({ message: 'Only Super Admin can assign Super Admin role.' });
                }
                const roleObj = store.roles.find(r => r.name === rName) || store.roles.find(r => r.name === SYSTEM_ROLES.EMPLOYEE);
                const { hashBase64, saltBase64 } = hashPassword(b.password);
                const newUser = {
                    id: store.nextUserId++, username: uname, fullName, email,
                    passwordHash: hashBase64, passwordSalt: saltBase64, roleIds: [roleObj.id],
                    isActive: true, failedLoginAttempts: 0, lockoutUntil: null, lastLoginAt: null,
                    twoFactorEnabled: false, loginAlertsEnabled: true,
                    createdAt: new Date().toISOString(), updatedAt: null
                };
                store.users.unshift(newUser);
                linkedUserId = newUser.id;
            }

            const emp = {
                id: store.nextEmployeeId++,
                employeeCode: generateNextEmployeeCode(store),
                fullName, email,
                phone: cleanOptional(b.phone, 30),
                address: cleanOptional(b.address, 300),
                departmentId: deptId,
                designationId: b.designationId ? Number(b.designationId) : null,
                userId: linkedUserId,
                joiningDate: b.joiningDate || todayStr,
                employmentStatus: b.employmentStatus || 'Active',
                isActive: true,
                createdAt: new Date().toISOString(),
                updatedAt: null
            };
            store.employees.push(emp);
            ensureLeaveBalancesForEmployee(store, emp.id, curYear);
            writeAudit(auth.userId, auth.username, 'CREATE_EMPLOYEE', `Created employee '${emp.fullName}' (${emp.employeeCode}).`, ip, 'Employee', emp.id);
            return res.status(201).json({ message: `Employee '${emp.fullName}' created!`, employee: mapEmployee(store, emp) });
        }

        if (req.method === 'PUT' && id) {
            if (!auth.hasPermission('UpdateEmployee')) return res.status(403).json({ message: 'Forbidden.' });
            const emp = store.employees.find(e => e.id === id);
            if (!emp) return res.status(404).json({ message: 'Employee not found.' });
            const b = req.body || {};
            if (b.fullName) emp.fullName = cleanOptional(b.fullName, 120);
            if (b.email && isValidEmail(b.email)) emp.email = cleanOptional(b.email, 150);
            if (b.phone !== undefined) emp.phone = cleanOptional(b.phone, 30);
            if (b.address !== undefined) emp.address = cleanOptional(b.address, 300);
            if (b.departmentId) emp.departmentId = Number(b.departmentId);
            if (b.designationId !== undefined) emp.designationId = b.designationId ? Number(b.designationId) : null;
            if (b.joiningDate) emp.joiningDate = b.joiningDate;
            if (b.employmentStatus) emp.employmentStatus = b.employmentStatus;
            emp.updatedAt = new Date().toISOString();
            writeAudit(auth.userId, auth.username, 'UPDATE_EMPLOYEE', `Updated employee '${emp.fullName}'.`, ip, 'Employee', emp.id);
            return res.status(200).json({ message: `Employee '${emp.fullName}' updated.`, employee: mapEmployee(store, emp) });
        }

        if (req.method === 'PATCH' && id && action === 'status') {
            if (!auth.hasPermission('UpdateEmployee')) return res.status(403).json({ message: 'Forbidden.' });
            const emp = store.employees.find(e => e.id === id);
            if (!emp) return res.status(404).json({ message: 'Employee not found.' });
            const nextActive = Boolean(req.body?.isActive);
            emp.isActive = nextActive;
            emp.employmentStatus = req.body?.employmentStatus || (nextActive ? 'Active' : 'Inactive');
            if (emp.userId) {
                const u = store.users.find(x => x.id === emp.userId);
                if (u) {
                    u.isActive = nextActive;
                    if (!nextActive) {
                        store.sessions.forEach(s => { if (s.userId === u.id) { s.isRevoked = true; store.revokedHashes.add(s.tokenHash); } });
                    }
                }
            }
            writeAudit(auth.userId, auth.username, 'UPDATE_EMPLOYEE_STATUS', `Set '${emp.fullName}' active=${nextActive}.`, ip, 'Employee', emp.id);
            return res.status(200).json({ message: `Employee ${nextActive ? 'activated' : 'deactivated'}.` });
        }

        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    // ==================== ROLES, PERMISSIONS & USER ROLES ====================
    if (resource === 'permissions') {
        if (!auth.hasPermission('ManageRoles') && !auth.hasPermission('ManageUsers')) {
            return res.status(403).json({ message: 'Forbidden.' });
        }
        return res.status(200).json(store.permissions);
    }

    if (resource === 'roles') {
        if (req.method === 'GET') {
            if (!auth.hasPermission('ManageRoles') && !auth.hasPermission('ManageUsers') && !auth.hasPermission('CreateEmployee')) {
                return res.status(403).json({ message: 'Forbidden.' });
            }
            return res.status(200).json(store.roles.map(r => mapRole(store, r)));
        }
        if (req.method === 'POST') {
            if (!auth.hasPermission('ManageRoles')) return res.status(403).json({ message: 'Forbidden.' });
            const name = cleanOptional(req.body?.name, 60);
            if (!name) return res.status(400).json({ message: 'Role name is required.' });
            if (store.roles.some(r => r.name.toLowerCase() === name.toLowerCase())) {
                return res.status(409).json({ message: `Role '${name}' already exists.` });
            }
            const role = {
                id: store.nextRoleId++, name,
                description: cleanOptional(req.body?.description, 250),
                isSystem: false, permissionIds: [],
                createdAt: new Date().toISOString()
            };
            store.roles.push(role);
            writeAudit(auth.userId, auth.username, 'CREATE_ROLE', `Created role '${name}'.`, ip, 'Role', role.id);
            return res.status(201).json({ message: `Role '${name}' created.`, role: mapRole(store, role) });
        }
        if (req.method === 'PUT' && id && action === 'permissions') {
            if (!auth.hasPermission('ManageRoles')) return res.status(403).json({ message: 'Forbidden.' });
            const role = store.roles.find(r => r.id === id);
            if (!role) return res.status(404).json({ message: 'Role not found.' });
            if (role.name === SYSTEM_ROLES.SUPER_ADMIN) {
                return res.status(400).json({ message: 'Super Admin permissions are locked to full access.' });
            }
            const validIds = new Set(store.permissions.map(p => p.id));
            role.permissionIds = Array.from(new Set((req.body?.permissionIds || []).map(Number).filter(pid => validIds.has(pid))));
            writeAudit(auth.userId, auth.username, 'UPDATE_ROLE_PERMISSIONS', `Updated permissions for role '${role.name}'.`, ip, 'Role', role.id);
            return res.status(200).json({ message: `Permissions saved for '${role.name}'.`, role: mapRole(store, role) });
        }
        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    if (resource === 'users' && id && action === 'roles' && req.method === 'PUT') {
        if (!auth.hasPermission('ManageRoles') && !auth.hasPermission('ManageUsers')) {
            return res.status(403).json({ message: 'Forbidden.' });
        }
        const target = store.users.find(u => u.id === id);
        if (!target) return res.status(404).json({ message: 'User not found.' });
        const validIds = new Set(store.roles.map(r => r.id));
        const nextIds = Array.from(new Set((req.body?.roleIds || []).map(Number).filter(rid => validIds.has(rid))));
        if (nextIds.length === 0) return res.status(400).json({ message: 'At least one role must be assigned.' });
        target.roleIds = nextIds;
        writeAudit(auth.userId, auth.username, 'ASSIGN_USER_ROLES', `Updated roles for '${target.username}'.`, ip, 'User', target.id);
        return res.status(200).json({ message: `Roles updated for '${target.username}'.` });
    }

    // ==================== ATTENDANCE ====================
    if (resource === 'attendance') {
        if (sub === 'check-in' && req.method === 'POST') {
            if (!auth.employeeId) return res.status(400).json({ message: 'No employee profile linked to this account.' });
            const existing = store.attendance.find(a => a.employeeId === auth.employeeId && a.workDate === todayStr);
            if (existing) return res.status(409).json({ message: 'You have already checked in today.' });

            const OFFICE_START_HOUR = 9;
            const OFFICE_START_MINUTE = 0;
            const now = new Date();
            const isLate = (now.getHours() > OFFICE_START_HOUR) || (now.getHours() === OFFICE_START_HOUR && now.getMinutes() > OFFICE_START_MINUTE);
            const rec = {
                id: store.nextAttendanceId++,
                employeeId: auth.employeeId,
                employeeName: auth.fullName || auth.username,
                employeeCode: auth.employeeCode || '—',
                departmentId: auth.employeeDepartmentId || null,
                departmentName: auth.employeeDepartmentName || '—',
                workDate: todayStr,
                checkInTime: now.toISOString(),
                checkOutTime: null,
                workMinutes: null,
                status: isLate ? 'Late' : 'Present',
                notes: cleanOptional(req.body?.notes, 250),
                createdAt: now.toISOString()
            };
            store.attendance.unshift(rec);
            writeAudit(auth.userId, auth.username, 'CHECK_IN', `Checked in (${rec.status}).`, ip, 'Attendance', rec.id);
            return res.status(201).json({ message: `Checked in successfully (${rec.status})!`, attendance: rec });
        }

        if (sub === 'check-out' && req.method === 'POST') {
            if (!auth.employeeId) return res.status(400).json({ message: 'No employee profile linked to this account.' });
            let rec = store.attendance.find(a => a.employeeId === auth.employeeId && a.workDate === todayStr);
            if (!rec) {
                rec = store.attendance.find(a => a.employeeId === auth.employeeId && a.checkInTime && !a.checkOutTime);
            }
            if (!rec) return res.status(400).json({ message: 'You must check in before checking out.' });
            if (rec.checkOutTime) return res.status(409).json({ message: 'You have already checked out today.' });

            const now = new Date();
            rec.checkOutTime = now.toISOString();
            rec.workMinutes = Math.max(0, Math.round((now.getTime() - new Date(rec.checkInTime).getTime()) / 60000));
            // Office hours 9:00 AM - 6:00 PM (540 min); < 270 min (4.5h) = HalfDay
            if (rec.workMinutes < 270 && rec.status === 'Present') rec.status = 'HalfDay';
            writeAudit(auth.userId, auth.username, 'CHECK_OUT', `Checked out (${rec.workMinutes} min).`, ip, 'Attendance', rec.id);
            return res.status(200).json({ message: 'Checked out successfully!', attendance: rec });
        }

        if (sub === 'my' && req.method === 'GET') {
            const list = auth.employeeId
                ? store.attendance.filter(a => a.employeeId === auth.employeeId)
                : [];
            return res.status(200).json(list);
        }

        if (sub === 'corrections') {
            if (req.method === 'POST') {
                if (!auth.employeeId) return res.status(400).json({ message: 'No employee profile linked.' });
                const attId = Number(req.body?.attendanceId);
                const reason = cleanOptional(req.body?.reason, 400);
                if (!reason || reason.length < 5) return res.status(400).json({ message: 'Please provide a clear reason (min 5 chars).' });
                const att = store.attendance.find(a => a.id === attId && a.employeeId === auth.employeeId);
                if (!att) return res.status(404).json({ message: 'Attendance record not found.' });
                const corr = {
                    id: store.nextCorrectionId++,
                    attendanceId: att.id,
                    employeeId: auth.employeeId,
                    employeeName: auth.fullName || auth.username,
                    employeeCode: auth.employeeCode || '—',
                    workDate: att.workDate,
                    requestedStatus: cleanOptional(req.body?.requestedStatus, 30),
                    reason,
                    status: 'Pending',
                    reviewedBy: null,
                    reviewedAt: null,
                    createdAt: new Date().toISOString()
                };
                store.attendanceCorrections.unshift(corr);
                writeAudit(auth.userId, auth.username, 'ATTENDANCE_CORRECTION_REQUEST', `Requested correction for ${att.workDate}.`, ip, 'Attendance', att.id);
                return res.status(201).json({ message: 'Correction request submitted.', correction: corr });
            }
            if (req.method === 'GET') {
                if (!auth.hasPermission('ViewAttendance') && !auth.hasPermission('ManageAttendance')) {
                    return res.status(403).json({ message: 'Forbidden.' });
                }
                let list = store.attendanceCorrections.slice();
                if (deptScoped) {
                    const empIds = new Set(store.employees.filter(e => e.departmentId === auth.employeeDepartmentId).map(e => e.id));
                    list = list.filter(c => empIds.has(c.employeeId));
                }
                return res.status(200).json(list.map(c => {
                    const meta = resolveEmployeeMeta(store, c.employeeId, c);
                    return { ...c, employeeName: meta.employeeName, employeeCode: meta.employeeCode };
                }));
            }
            if (req.method === 'PATCH' && id && action === 'review') {
                if (!auth.hasPermission('ManageAttendance')) return res.status(403).json({ message: 'Forbidden.' });
                const corr = store.attendanceCorrections.find(c => c.id === id);
                if (!corr) return res.status(404).json({ message: 'Correction request not found.' });
                const dec = String(req.body?.decision || '');
                if (!['Approved', 'Rejected'].includes(dec)) return res.status(400).json({ message: 'Decision must be Approved or Rejected.' });
                corr.status = dec;
                corr.reviewedBy = auth.username;
                corr.reviewedAt = new Date().toISOString();
                if (dec === 'Approved' && corr.requestedStatus) {
                    const att = store.attendance.find(a => a.id === corr.attendanceId);
                    if (att) att.status = corr.requestedStatus;
                }
                writeAudit(auth.userId, auth.username, 'ATTENDANCE_CORRECTION_REVIEW', `${dec} correction #${id}.`, ip, 'Attendance', id);
                return res.status(200).json({ message: `Correction ${dec.toLowerCase()}.` });
            }
            return res.status(405).json({ message: 'Method Not Allowed' });
        }

        if (req.method === 'GET') {
            if (!auth.hasPermission('ViewAttendance') && !auth.hasPermission('ManageAttendance')) {
                return res.status(403).json({ message: 'Forbidden.' });
            }
            const from = req.query?.from || '';
            const to = req.query?.to || '';
            const deptId = req.query?.departmentId ? Number(req.query.departmentId) : null;
            const stFilter = String(req.query?.status || '').trim().toLowerCase();
            let list = store.attendance.slice().map(a => ({ ...a, ...resolveEmployeeMeta(store, a.employeeId, a) }));
            if (deptScoped) list = list.filter(a => a.departmentId === auth.employeeDepartmentId);
            if (from) list = list.filter(a => a.workDate >= from);
            if (to) list = list.filter(a => a.workDate <= to);
            if (deptId) list = list.filter(a => a.departmentId === deptId);
            if (stFilter) list = list.filter(a => String(a.status || '').toLowerCase() === stFilter);
            return res.status(200).json(list);
        }

        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    // ==================== LEAVES ====================
    if (resource === 'leaves') {
        if (sub === 'types' && req.method === 'GET') {
            return res.status(200).json(store.leaveTypes.filter(t => t.isActive));
        }

        if (sub === 'balance' && req.method === 'GET') {
            if (!auth.employeeId) return res.status(200).json([]);
            ensureLeaveBalancesForEmployee(store, auth.employeeId, curYear);
            return res.status(200).json(store.leaveBalances
                .filter(b => b.employeeId === auth.employeeId && b.year === curYear)
                .map(b => {
                    const lt = store.leaveTypes.find(t => t.id === b.leaveTypeId);
                    return {
                        id: b.id,
                        leaveTypeId: b.leaveTypeId,
                        leaveTypeName: lt ? lt.name : 'Leave',
                        year: b.year,
                        allocatedDays: b.allocatedDays,
                        usedDays: b.usedDays,
                        remainingDays: b.allocatedDays - b.usedDays
                    };
                }));
        }

        if (sub === 'my' && req.method === 'GET') {
            if (!auth.employeeId) return res.status(200).json([]);
            return res.status(200).json(store.leaveRequests
                .filter(r => r.employeeId === auth.employeeId)
                .map(r => {
                    const lt = store.leaveTypes.find(t => t.id === r.leaveTypeId);
                    const meta = resolveEmployeeMeta(store, r.employeeId, r);
                    return { ...r, ...meta, leaveTypeName: lt ? lt.name : 'Leave' };
                }));
        }

        if (req.method === 'POST' && !id) {
            if (!auth.employeeId) return res.status(400).json({ message: 'No employee profile linked.' });
            const { leaveTypeId, startDate, endDate, reason } = req.body || {};
            const lt = store.leaveTypes.find(t => t.id === Number(leaveTypeId) && t.isActive);
            if (!lt) return res.status(400).json({ message: 'Invalid leave type.' });
            if (!startDate || !endDate || endDate < startDate) return res.status(400).json({ message: 'Valid start and end dates are required.' });
            const cleanReason = cleanOptional(reason, 500);
            if (!cleanReason || cleanReason.length < 5) return res.status(400).json({ message: 'Please provide a reason (min 5 chars).' });

            const totalDays = calcWorkingDays(startDate, endDate);
            const yr = Number(String(startDate).slice(0, 4)) || curYear;
            ensureLeaveBalancesForEmployee(store, auth.employeeId, yr);
            const bal = store.leaveBalances.find(b => b.employeeId === auth.employeeId && b.leaveTypeId === lt.id && b.year === yr);
            if (lt.isPaid && bal && (bal.allocatedDays - bal.usedDays) < totalDays) {
                return res.status(400).json({ message: `Insufficient ${lt.name} balance (${bal.allocatedDays - bal.usedDays} day(s) remaining).` });
            }

            const reqObj = {
                id: store.nextLeaveRequestId++,
                employeeId: auth.employeeId,
                employeeName: auth.fullName || auth.username,
                employeeCode: auth.employeeCode || '—',
                departmentId: auth.employeeDepartmentId || null,
                departmentName: auth.employeeDepartmentName || '—',
                leaveTypeId: lt.id,
                startDate, endDate, totalDays,
                reason: cleanReason,
                status: 'Pending',
                approvedBy: null,
                decisionComment: null,
                decisionAt: null,
                createdAt: new Date().toISOString()
            };
            store.leaveRequests.unshift(reqObj);
            writeAudit(auth.userId, auth.username, 'LEAVE_APPLIED', `Applied for ${totalDays}d ${lt.name}.`, ip, 'LeaveRequest', reqObj.id);
            return res.status(201).json({ message: `Leave application submitted (${totalDays} day(s), status: Pending).`, id: reqObj.id, totalDays, status: reqObj.status, request: reqObj });
        }

        if (req.method === 'PATCH' && id && action === 'cancel') {
            const reqObj = store.leaveRequests.find(r => r.id === id && r.employeeId === auth.employeeId);
            if (!reqObj) return res.status(404).json({ message: 'Leave request not found.' });
            if (reqObj.status !== 'Pending') return res.status(400).json({ message: 'Only pending requests can be cancelled.' });
            reqObj.status = 'Cancelled';
            writeAudit(auth.userId, auth.username, 'LEAVE_CANCELLED', `Cancelled leave request #${id}.`, ip, 'LeaveRequest', id);
            return res.status(200).json({ message: 'Leave request cancelled.' });
        }

        if (req.method === 'PATCH' && id && (action === 'approve' || action === 'reject')) {
            if (!auth.hasPermission('ApproveLeave')) return res.status(403).json({ message: 'Forbidden.' });
            const reqObj = store.leaveRequests.find(r => r.id === id);
            if (!reqObj) return res.status(404).json({ message: 'Leave request not found.' });
            if (reqObj.status !== 'Pending') return res.status(400).json({ message: 'Request already processed.' });

            if (action === 'approve') {
                const yr = Number(String(reqObj.startDate).slice(0, 4)) || curYear;
                ensureLeaveBalancesForEmployee(store, reqObj.employeeId, yr);
                const bal = store.leaveBalances.find(b => b.employeeId === reqObj.employeeId && b.leaveTypeId === reqObj.leaveTypeId && b.year === yr);
                if (bal) bal.usedDays += reqObj.totalDays;
                reqObj.status = 'Approved';
                // Sync approved leave days into Attendance as OnLeave
                const lt = store.leaveTypes.find(t => t.id === reqObj.leaveTypeId);
                const noteText = `${lt ? lt.name : 'Leave'}: ${reqObj.reason}`.slice(0, 250);
                const start = new Date(`${reqObj.startDate}T00:00:00Z`);
                const end = new Date(`${reqObj.endDate}T00:00:00Z`);
                const days = [];
                let hasWeekdays = false;
                for (let d = new Date(start); d <= end; d.setUTCDate(d.getUTCDate() + 1)) {
                    const iso = d.toISOString().slice(0, 10);
                    const dow = d.getUTCDay();
                    if (dow !== 0 && dow !== 6) hasWeekdays = true;
                    days.push({ iso, dow });
                }
                for (const { iso, dow } of days) {
                    if (hasWeekdays && (dow === 0 || dow === 6)) continue;
                    const existing = store.attendance.find(a => a.employeeId === reqObj.employeeId && a.workDate === iso);
                    const meta = resolveEmployeeMeta(store, reqObj.employeeId, reqObj);
                    if (!existing) {
                        store.attendance.unshift({
                            id: store.nextAttendanceId++,
                            employeeId: reqObj.employeeId,
                            employeeName: meta.employeeName,
                            employeeCode: meta.employeeCode,
                            departmentId: meta.departmentId,
                            departmentName: meta.departmentName,
                            workDate: iso,
                            checkInTime: null,
                            checkOutTime: null,
                            workMinutes: null,
                            status: 'OnLeave',
                            notes: noteText,
                            createdAt: new Date().toISOString()
                        });
                    } else if (!existing.checkInTime) {
                        existing.status = 'OnLeave';
                        existing.notes = noteText;
                    }
                }
            } else {
                reqObj.status = 'Rejected';
            }
            reqObj.approvedBy = auth.username;
            reqObj.decisionAt = new Date().toISOString();
            writeAudit(auth.userId, auth.username, action === 'approve' ? 'LEAVE_APPROVED' : 'LEAVE_REJECTED', `${reqObj.status} leave #${id}.`, ip, 'LeaveRequest', id);
            return res.status(200).json({ message: `Leave request ${reqObj.status.toLowerCase()}.` });
        }

        if (req.method === 'GET' && !id) {
            if (!auth.hasPermission('ApproveLeave') && !auth.hasPermission('ViewAttendance') && !auth.hasPermission('ViewReports')) {
                return res.status(403).json({ message: 'Forbidden.' });
            }
            const deptId = req.query?.departmentId ? Number(req.query.departmentId) : null;
            const stFilter = String(req.query?.status || '').trim().toLowerCase();
            let list = store.leaveRequests.slice().map(r => {
                const lt = store.leaveTypes.find(t => t.id === r.leaveTypeId);
                return { ...r, ...resolveEmployeeMeta(store, r.employeeId, r), leaveTypeName: lt ? lt.name : 'Leave' };
            });
            if (deptScoped) list = list.filter(r => r.departmentId === auth.employeeDepartmentId);
            if (deptId) list = list.filter(r => r.departmentId === deptId);
            if (stFilter) list = list.filter(r => String(r.status || '').toLowerCase() === stFilter);
            return res.status(200).json(list);
        }

        return res.status(405).json({ message: 'Method Not Allowed' });
    }

    // ==================== REPORTS ====================
    if (resource === 'reports' && req.method === 'GET') {
        if (!auth.hasPermission('ViewReports')) return res.status(403).json({ message: 'Forbidden. Missing ViewReports permission.' });
        const deptId = req.query?.departmentId ? Number(req.query.departmentId) : null;
        const from = req.query?.from || '';
        const to = req.query?.to || '';
        const fmt = String(req.query?.format || 'json').toLowerCase();

        const sendCsv = (filename, headers, rows) => {
            const lines = [headers.join(',')];
            for (const r of rows) lines.push(headers.map(h => escapeCsvCell(r[h])).join(','));
            res.setHeader('Content-Type', 'text/csv; charset=utf-8');
            res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
            return res.status(200).send(lines.join('\r\n'));
        };

        if (sub === 'employees') {
            let list = store.employees.slice();
            if (deptScoped) list = list.filter(e => e.departmentId === auth.employeeDepartmentId);
            if (deptId) list = list.filter(e => e.departmentId === deptId);
            const rows = list.map(e => {
                const m = mapEmployee(store, e);
                return {
                    EmployeeCode: m.employeeCode, FullName: m.fullName, Email: m.email,
                    Phone: m.phone || '', Department: m.departmentName,
                    Designation: m.designationTitle || '', JoiningDate: m.joiningDate,
                    Status: m.employmentStatus, Active: m.isActive ? 'Yes' : 'No'
                };
            });
            if (fmt === 'csv') return sendCsv(`employees_report_${todayStr}.csv`, ['EmployeeCode', 'FullName', 'Email', 'Phone', 'Department', 'Designation', 'JoiningDate', 'Status', 'Active'], rows);
            return res.status(200).json({ report: 'Employees', generatedAt: new Date().toISOString(), count: rows.length, rows });
        }

        if (sub === 'attendance') {
            let list = store.attendance.slice();
            const statusFilter = String(req.query?.status || '').trim().toLowerCase();
            if (from) list = list.filter(a => a.workDate >= from);
            if (to) list = list.filter(a => a.workDate <= to);
            if (statusFilter) list = list.filter(a => String(a.status || '').toLowerCase() === statusFilter);
            const rows = list.map(a => {
                const meta = resolveEmployeeMeta(store, a.employeeId, a);
                return {
                    WorkDate: a.workDate,
                    EmployeeCode: meta.employeeCode,
                    EmployeeName: meta.employeeName,
                    Department: meta.departmentName,
                    CheckIn: a.checkInTime || '',
                    CheckOut: a.checkOutTime || '',
                    WorkMinutes: a.workMinutes || 0,
                    Status: a.status,
                    Notes: a.notes || '',
                    _deptId: meta.departmentId
                };
            }).filter(r => (!deptScoped || r._deptId === auth.employeeDepartmentId) && (!deptId || r._deptId === deptId))
              .map(({ _deptId, ...rest }) => rest);
            if (fmt === 'csv') return sendCsv(`attendance_report_${todayStr}.csv`, ['WorkDate', 'EmployeeCode', 'EmployeeName', 'Department', 'CheckIn', 'CheckOut', 'WorkMinutes', 'Status', 'Notes'], rows);
            return res.status(200).json({ report: 'Attendance', generatedAt: new Date().toISOString(), count: rows.length, rows });
        }

        if (sub === 'leaves') {
            let list = store.leaveRequests.slice();
            const statusFilter = String(req.query?.status || '').trim().toLowerCase();
            if (from) list = list.filter(r => r.endDate >= from);
            if (to) list = list.filter(r => r.startDate <= to);
            if (statusFilter) list = list.filter(r => String(r.status || '').toLowerCase() === statusFilter);
            const rows = list.map(r => {
                const meta = resolveEmployeeMeta(store, r.employeeId, r);
                const lt = store.leaveTypes.find(t => t.id === r.leaveTypeId);
                return {
                    EmployeeCode: meta.employeeCode,
                    EmployeeName: meta.employeeName,
                    Department: meta.departmentName,
                    LeaveType: lt ? lt.name : '',
                    StartDate: r.startDate, EndDate: r.endDate,
                    TotalDays: r.totalDays, Reason: r.reason || '',
                    Status: r.status, ReviewedBy: r.approvedBy || '',
                    _deptId: meta.departmentId
                };
            }).filter(r => (!deptScoped || r._deptId === auth.employeeDepartmentId) && (!deptId || r._deptId === deptId))
              .map(({ _deptId, ...rest }) => rest);
            if (fmt === 'csv') return sendCsv(`leaves_report_${todayStr}.csv`, ['EmployeeCode', 'EmployeeName', 'Department', 'LeaveType', 'StartDate', 'EndDate', 'TotalDays', 'Reason', 'Status', 'ReviewedBy'], rows);
            return res.status(200).json({ report: 'Leaves', generatedAt: new Date().toISOString(), count: rows.length, rows });
        }

        return res.status(404).json({ message: 'Report not found.' });
    }

    return res.status(404).json({ message: 'EMS endpoint not found.' });
};
