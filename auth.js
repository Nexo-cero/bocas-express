/**
 * js/auth.js  —  BoscasExpress v2.0
 * ─────────────────────────────────────────────────────────────
 * Maneja todo el flujo de autenticación:
 *   1. Registro  → envía código al correo
 *   2. Verificación → modal con 6 inputs
 *   3. Selección de rol → pantalla post-verificación
 *   4. Login  → sesión con JWT
 *   5. Menú de perfil → foto + nombre + estado + opciones
 * ─────────────────────────────────────────────────────────────
 */

const AUTH_KEY = 'boscas_auth';

/* ══════════════════════════════════════════════════════════════
   SESIÓN
   ══════════════════════════════════════════════════════════════ */

function setAuth(data)    { localStorage.setItem(AUTH_KEY, JSON.stringify(data)); }
function clearAuth()      { localStorage.removeItem(AUTH_KEY); }
function getAuth()        {
    try { return JSON.parse(localStorage.getItem(AUTH_KEY)); } catch { return null; }
}
function getToken()       { return getAuth()?.token || null; }
function getCurrentUser() { return getAuth()?.user  || null; }
function getAuthHeaders() {
    const t = getToken();
    return t ? { Authorization: `Bearer ${t}` } : {};
}

/* ══════════════════════════════════════════════════════════════
   MODAL DE VERIFICACIÓN — inputs de un solo dígito
   ══════════════════════════════════════════════════════════════ */

/**
 * Abre el modal de verificación de correo.
 * @param {string} email - Correo al que se envió el código.
 */
function openVerifyModal(email) {
    document.getElementById('verifyEmailLabel').textContent = email;
    document.getElementById('verifyModal').classList.remove('hidden');
    document.getElementById('verifyModal').dataset.email = email;
    // Limpiar inputs y enfocar el primero
    document.querySelectorAll('.code-input').forEach(i => i.value = '');
    document.querySelector('.code-input').focus();
    document.getElementById('verifyError').textContent = '';
}

function closeVerifyModal() {
    document.getElementById('verifyModal').classList.add('hidden');
}

/** Navega entre los inputs del código al escribir */
function initCodeInputs() {
    const inputs = document.querySelectorAll('.code-input');
    inputs.forEach((input, idx) => {
        input.addEventListener('input', () => {
            input.value = input.value.replace(/\D/g, '').slice(-1);
            if (input.value && idx < inputs.length - 1) {
                inputs[idx + 1].focus();
            }
            // Auto-submit si todos están llenos
            const code = [...inputs].map(i => i.value).join('');
            if (code.length === 6) submitVerifyCode();
        });

        input.addEventListener('keydown', (e) => {
            if (e.key === 'Backspace' && !input.value && idx > 0) {
                inputs[idx - 1].focus();
            }
        });

        // Permitir pegar el código completo
        input.addEventListener('paste', (e) => {
            e.preventDefault();
            const pasted = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6);
            [...pasted].forEach((char, i) => {
                if (inputs[i]) inputs[i].value = char;
            });
            if (pasted.length === 6) submitVerifyCode();
            else inputs[Math.min(pasted.length, 5)].focus();
        });
    });
}

/** Recoge el código y lo envía al servidor */
async function submitVerifyCode() {
    const email = document.getElementById('verifyModal').dataset.email;
    const code  = [...document.querySelectorAll('.code-input')].map(i => i.value).join('');
    const errorEl = document.getElementById('verifyError');
    const btn     = document.getElementById('btnVerify');

    if (code.length < 6) {
        errorEl.textContent = 'Ingresa los 6 dígitos del código.';
        return;
    }

    btn.disabled = true;
    btn.textContent = 'Verificando...';
    errorEl.textContent = '';

    try {
        const res    = await fetch('/api/verify-email', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ email, code })
        });
        const result = await res.json();

        if (!res.ok) {
            errorEl.textContent = result.message || 'Código incorrecto.';
            btn.disabled = false;
            btn.textContent = 'Confirmar';
            return;
        }

        // Verificación exitosa
        setAuth({ user: result.user, token: result.token });
        closeVerifyModal();

        // Si no tiene rol aún → mostrar selector de rol
        if (!result.user.role) {
            openRoleModal();
        } else {
            updateNavProfile(result.user);
            showToast('¡Bienvenido a BoscasExpress! 🎉', 'success');
        }

    } catch {
        errorEl.textContent = 'Error de conexión. Intenta nuevamente.';
        btn.disabled = false;
        btn.textContent = 'Confirmar';
    }
}

/** Reenviar código */
async function resendCode() {
    const email   = document.getElementById('verifyModal').dataset.email;
    const errorEl = document.getElementById('verifyError');

    try {
        const res    = await fetch('/api/resend-code', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ email })
        });
        const result = await res.json();
        errorEl.style.color = res.ok ? '#10b981' : '#ef4444';
        errorEl.textContent  = result.message;
        setTimeout(() => { errorEl.style.color = '#ef4444'; }, 4000);
    } catch {
        errorEl.textContent = 'Error al reenviar. Intenta nuevamente.';
    }
}

/* ══════════════════════════════════════════════════════════════
   MODAL DE SELECCIÓN DE ROL
   ══════════════════════════════════════════════════════════════ */

function openRoleModal() {
    document.getElementById('roleModal').classList.remove('hidden');
    document.querySelectorAll('.role-card').forEach(c => c.classList.remove('selected'));
    document.getElementById('roleError').textContent = '';
    document.getElementById('btnConfirmRole').disabled = true;
}

function closeRoleModal() {
    document.getElementById('roleModal').classList.add('hidden');
}

function selectRole(role) {
    document.querySelectorAll('.role-card').forEach(c => c.classList.remove('selected'));
    document.querySelector(`.role-card[data-role="${role}"]`).classList.add('selected');
    document.getElementById('btnConfirmRole').disabled = false;
    document.getElementById('roleModal').dataset.selected = role;
}

async function confirmRole() {
    const role    = document.getElementById('roleModal').dataset.selected;
    const errorEl = document.getElementById('roleError');
    const btn     = document.getElementById('btnConfirmRole');

    if (!role) return;
    btn.disabled = true;
    btn.textContent = 'Guardando...';

    try {
        const res    = await fetch('/api/me/role', {
            method:  'PUT',
            headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
            body:    JSON.stringify({ role })
        });
        const result = await res.json();

        if (!res.ok) {
            errorEl.textContent = result.message;
            btn.disabled = false;
            btn.textContent = 'Confirmar';
            return;
        }

        // Actualizar usuario en sesión
        const auth = getAuth();
        auth.user.role = role;
        setAuth(auth);

        closeRoleModal();
        updateNavProfile(auth.user);

        // Si estamos en profile.html → recargar para mostrar el nuevo formulario
        const currentPage = window.location.pathname.split('/').pop();
        if (currentPage === 'profile.html') {
            showToast('Rol actualizado.', 'success');
            setTimeout(() => { window.location.reload(); }, 500);
        } else {
            showToast('¡Cuenta creada! Completa tu perfil.', 'success');
            setTimeout(() => { window.location.href = 'profile.html'; }, 600);
        }

    } catch {
        errorEl.textContent = 'Error de conexión.';
        btn.disabled = false;
        btn.textContent = 'Confirmar';
    }
}

/* ══════════════════════════════════════════════════════════════
   NAVEGACIÓN — menú de perfil
   ══════════════════════════════════════════════════════════════ */

const ROLE_LABELS = {
    worker:  'Trabajador',
    client:  'Solicitante',
    company: 'Empresa'
};

const STATUS_LABELS = {
    available:   { text: 'Disponible',    color: '#10b981' },
    busy:        { text: 'Ocupado',        color: '#f59e0b' },
    unavailable: { text: 'No disponible', color: '#ef4444' }
};

/**
 * Cambia el botón "Iniciar sesión" por el menú de perfil del usuario.
 */
function updateNavProfile(user) {
    const navArea = document.getElementById('navAuthArea');
    if (!navArea) return;

    const status  = user.status || 'available';
    const sl      = STATUS_LABELS[status];
    const initial = (user.name || '?')[0].toUpperCase();

    navArea.innerHTML = `
        <div class="nav-profile" id="navProfile">
            <button class="nav-profile-btn" onclick="toggleProfileMenu()" aria-expanded="false">
                <div class="nav-avatar" style="background: var(--accent);">
                    ${user.avatar_url
                        ? `<img src="${user.avatar_url}" alt="${user.name}">`
                        : `<span>${initial}</span>`
                    }
                </div>
                <div class="nav-profile-info">
                    <span class="nav-profile-label">Mi perfil</span>
                    <span class="nav-profile-name">${user.name}</span>
                    <span class="nav-profile-status" style="color:${sl.color};">
                        <span class="status-dot" style="background:${sl.color};"></span>
                        ${sl.text}
                    </span>
                </div>
                <svg class="chevron" width="14" height="14" viewBox="0 0 24 24" fill="none"
                     stroke="currentColor" stroke-width="2.5">
                    <polyline points="6 9 12 15 18 9"/>
                </svg>
            </button>

            <div class="profile-dropdown hidden" id="profileDropdown">
                <div class="dropdown-header">
                    <p class="dd-name">${user.name}</p>
                    <p class="dd-email">${user.email || ''}</p>
                    <p class="dd-role">${ROLE_LABELS[user.role] || 'Sin rol'}</p>
                </div>

                <div class="dropdown-section">
                    <p class="dropdown-label">Mi estado</p>
                    <button class="dd-status-btn ${status === 'available'   ? 'active' : ''}"
                            onclick="changeStatus('available')">
                        <span class="sdot" style="background:#10b981;"></span> Disponible
                    </button>
                    <button class="dd-status-btn ${status === 'busy'        ? 'active' : ''}"
                            onclick="changeStatus('busy')">
                        <span class="sdot" style="background:#f59e0b;"></span> Ocupado
                    </button>
                    <button class="dd-status-btn ${status === 'unavailable' ? 'active' : ''}"
                            onclick="changeStatus('unavailable')">
                        <span class="sdot" style="background:#ef4444;"></span> No disponible
                    </button>
                </div>

                <div class="dropdown-section">
                    <a class="dd-link" href="profile.html">Mi perfil</a>
                    <a class="dd-link" id="ddChangeRole" onclick="openRoleModal()">Cambiar rol</a>
                </div>

                <div class="dropdown-section dropdown-danger">
                    <button class="dd-link danger" onclick="confirmDeleteAccount()">
                        Eliminar perfil
                    </button>
                    <button class="dd-link logout" onclick="logout()">
                        Cerrar sesión
                    </button>
                </div>
            </div>
        </div>
    `;
}

/** Mostrar / ocultar el menú desplegable */
function toggleProfileMenu() {
    const dropdown = document.getElementById('profileDropdown');
    const btn      = document.querySelector('.nav-profile-btn');
    if (!dropdown) return;
    const isOpen = !dropdown.classList.contains('hidden');
    dropdown.classList.toggle('hidden', isOpen);
    btn?.setAttribute('aria-expanded', String(!isOpen));
}

/** Cerrar menú al hacer clic fuera */
function initOutsideClick() {
    document.addEventListener('click', (e) => {
        const profile = document.getElementById('navProfile');
        if (profile && !profile.contains(e.target)) {
            document.getElementById('profileDropdown')?.classList.add('hidden');
        }
    });
}

/** Cambiar estado del trabajador */
async function changeStatus(status) {
    try {
        const res = await fetch('/api/me/status', {
            method:  'PUT',
            headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
            body:    JSON.stringify({ status })
        });
        if (!res.ok) return;

        const auth  = getAuth();
        auth.user.status = status;
        setAuth(auth);
        updateNavProfile(auth.user);

        const label = STATUS_LABELS[status].text;
        showToast(`Estado cambiado a: ${label}`, 'success');

    } catch {
        showToast('No se pudo actualizar el estado.', 'error');
    }
}

/** Confirmar eliminación de cuenta */
function confirmDeleteAccount() {
    const modal = document.getElementById('deleteModal');
    if (modal) modal.classList.remove('hidden');
}

async function deleteAccount() {
    try {
        const res = await fetch('/api/me', {
            method:  'DELETE',
            headers: getAuthHeaders()
        });
        if (res.ok) {
            clearAuth();
            showToast('Cuenta eliminada.', 'success');
            setTimeout(() => { window.location.href = 'index.html'; }, 1500);
        }
    } catch {
        showToast('Error al eliminar la cuenta.', 'error');
    }
}

/* ══════════════════════════════════════════════════════════════
   REGISTRO
   ══════════════════════════════════════════════════════════════ */

async function register(event) {
    event.preventDefault();
    const form = event.target;
    const btn  = form.querySelector('button[type="submit"]');
    const msgEl = document.getElementById('registerMessage');
    msgEl.textContent = '';

    const name     = form.name.value.trim();
    const email    = form.email.value.trim();
    const password = form.password.value.trim();

    if (!name || !email || !password) {
        msgEl.textContent = 'Completa todos los campos.';
        return;
    }
    if (password.length < 6) {
        msgEl.textContent = 'La contraseña debe tener al menos 6 caracteres.';
        return;
    }

    btn.disabled = true;
    btn.textContent = 'Creando cuenta...';

    try {
        const res    = await fetch('/api/register', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ name, email, password })
        });
        const result = await res.json();

        if (!res.ok) {
            msgEl.textContent = result.message || 'No se pudo crear la cuenta.';
            btn.disabled = false;
            btn.textContent = 'Crear cuenta';
            return;
        }

        form.reset();
        openVerifyModal(email);

    } catch {
        msgEl.textContent = 'Error de conexión con el servidor.';
        btn.disabled = false;
        btn.textContent = 'Crear cuenta';
    }
}

/* ══════════════════════════════════════════════════════════════
   LOGIN
   ══════════════════════════════════════════════════════════════ */

async function login(event) {
    event.preventDefault();
    const form  = event.target;
    const btn   = form.querySelector('button[type="submit"]');
    const msgEl = document.getElementById('loginMessage');
    msgEl.textContent = '';

    const email    = form.email.value.trim();
    const password = form.password.value.trim();

    if (!email || !password) {
        msgEl.textContent = 'Ingresa correo y contraseña.';
        return;
    }

    btn.disabled = true;
    btn.textContent = 'Ingresando...';

    try {
        const res    = await fetch('/api/login', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ email, password })
        });
        const result = await res.json();

        if (!res.ok) {
            // Cuenta no verificada → abrir modal de verificación
            if (result.needsVerification) {
                openVerifyModal(result.email);
                btn.disabled = false;
                btn.textContent = 'Ingresar';
                return;
            }
            msgEl.textContent = result.message || 'Error de autenticación.';
            btn.disabled = false;
            btn.textContent = 'Ingresar';
            return;
        }

        setAuth({ user: result.user, token: result.token });
        updateNavProfile(result.user);

        // Si no tiene rol → seleccionar
        if (!result.user.role) {
            openRoleModal();
        } else {
            showToast(`¡Bienvenido de nuevo, ${result.user.name}!`, 'success');
        }

    } catch {
        msgEl.textContent = 'No se pudo conectar con el servidor.';
        btn.disabled = false;
        btn.textContent = 'Ingresar';
    }
}

/* ══════════════════════════════════════════════════════════════
   LOGOUT
   ══════════════════════════════════════════════════════════════ */

function logout() {
    clearAuth();
    const navArea = document.getElementById('navAuthArea');
    if (navArea) {
        navArea.innerHTML = `
            <a class="btn-nav-login" href="#login">Iniciar sesión</a>
        `;
    }
    showToast('Sesión cerrada correctamente.', 'success');
    // Cerrar modal delete si estaba abierto
    document.getElementById('deleteModal')?.classList.add('hidden');
}

/* ══════════════════════════════════════════════════════════════
   TOAST (notificación flotante)
   ══════════════════════════════════════════════════════════════ */

function showToast(message, type = 'success') {
    const existing = document.getElementById('toastNotif');
    if (existing) existing.remove();

    const toast = document.createElement('div');
    toast.id        = 'toastNotif';
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    document.body.appendChild(toast);

    setTimeout(() => toast.classList.add('toast-show'), 10);
    setTimeout(() => {
        toast.classList.remove('toast-show');
        setTimeout(() => toast.remove(), 300);
    }, 3500);
}

/* ══════════════════════════════════════════════════════════════
   INICIALIZACIÓN
   ══════════════════════════════════════════════════════════════ */

function initAuth() {
    // Formularios
    document.getElementById('registerForm')?.addEventListener('submit', register);
    document.getElementById('loginForm')?.addEventListener('submit', login);

    // Verificación
    document.getElementById('btnVerify')?.addEventListener('click', submitVerifyCode);
    document.getElementById('btnResend')?.addEventListener('click', resendCode);
    document.getElementById('btnCloseVerify')?.addEventListener('click', closeVerifyModal);

    // Rol
    document.getElementById('btnConfirmRole')?.addEventListener('click', confirmRole);
    document.querySelectorAll('.role-card').forEach(card => {
        card.addEventListener('click', () => selectRole(card.dataset.role));
    });

    // Eliminar cuenta
    document.getElementById('btnConfirmDelete')?.addEventListener('click', deleteAccount);
    document.getElementById('btnCancelDelete')?.addEventListener('click', () => {
        document.getElementById('deleteModal')?.classList.add('hidden');
    });

    // Clic fuera cierra menú
    initOutsideClick();

    // Inputs del código
    initCodeInputs();

    // Restaurar sesión
    const user = getCurrentUser();
    if (user) {
        updateNavProfile(user);
    }
}
