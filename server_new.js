/**
 * server.js  —  BoscasExpress v2.0
 * ─────────────────────────────────────────────────────
 * Servidor Express + SQLite con autenticación por correo verificado.
 *
 * Rutas disponibles:
 *
 *   AUTH
 *   POST /api/register          → Crear cuenta (envía código al correo)
 *   POST /api/verify-email      → Verificar código de 6 dígitos
 *   POST /api/resend-code       → Reenviar código si expiró
 *   POST /api/login             → Iniciar sesión (devuelve JWT)
 *
 *   PERFIL (requiere JWT)
 *   GET  /api/me                → Datos del usuario actual
 *   PUT  /api/me/role           → Seleccionar rol tras registro
 *   PUT  /api/me/status         → Cambiar estado (disponible/ocupado/no_disponible)
 *   DELETE /api/me              → Eliminar cuenta
 *
 *   PERFILES SEGÚN ROL (requiere JWT)
 *   POST /api/profile/worker    → Crear/actualizar perfil de trabajador
 *   POST /api/profile/client    → Crear/actualizar perfil de solicitante
 *   POST /api/profile/company   → Crear/actualizar perfil de empresa
 *
 *   DIRECTORIO PÚBLICO
 *   GET  /api/workers           → Listar trabajadores verificados
 *   GET  /api/workers/:id       → Ver perfil de un trabajador
 *
 *   SOLICITUDES DE TRABAJO (requiere JWT)
 *   GET  /api/requests          → Listar solicitudes del usuario
 *   POST /api/requests          → Crear nueva solicitud
 *   PUT  /api/requests/:id      → Actualizar estado de solicitud
 *   DELETE /api/requests/:id    → Eliminar solicitud completada
 *
 *   RESEÑAS
 *   POST /api/reviews           → Dejar reseña al trabajador (requiere JWT)
 *   GET  /api/reviews/:workerId → Ver reseñas de un trabajador
 *   POST /api/google-verify      → Verificar código Google OAuth
 * ─────────────────────────────────────────────────────
 */

require('dotenv').config();

const express    = require('express');
const http       = require('http');
const { Server } = require('socket.io');
const path       = require('path');
const fs         = require('fs');
const sqlite3    = require('sqlite3').verbose();
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const multer     = require('multer');
const passport   = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const { sendVerificationEmail, sendWelcomeEmail } = require('./mailer');

/* ── Configuración ───────────────────────────────────────── */
const app          = express();
const httpServer   = http.createServer(app);
const io           = new Server(httpServer, { cors: { origin: "*" } });
const PORT         = process.env.PORT       || 3000;
const DB_FILE      = path.join(__dirname, 'database.db');
const JWT_SECRET   = process.env.JWT_SECRET || 'clave_por_defecto_cambiame';
const TOKEN_EXPIRY = '8h';

/* ── Middleware global ─────────────────────────────────────── */
app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));   // Sirve index.html, app.html, CSS, JS

/* ── Archivos subidos (avatars) ─────────────────────────────── */
const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR);
app.use('/uploads', express.static(UPLOADS_DIR));

const storage = multer.diskStorage({
    destination: UPLOADS_DIR,
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        cb(null, `avatar-${Date.now()}${ext}`);
    }
});
const upload = multer({
    storage,
    limits: { fileSize: 2 * 1024 * 1024 }, // 2MB
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg', 'image/png', 'image/webp'];
        cb(null, allowed.includes(file.mimetype));
    }
});

/* ════════════
   GOOGLE OAUTH
   ══════════ */

const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || '';
const GOOGLE_CALLBACK_URL = process.env.GOOGLE_CALLBACK_URL || 'http://localhost:3000/auth/google/callback';

if (GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET) {
    passport.use(new GoogleStrategy({
        clientID: GOOGLE_CLIENT_ID,
        clientSecret: GOOGLE_CLIENT_SECRET,
        callbackURL: GOOGLE_CALLBACK_URL,
    }, (accessToken, refreshToken, profile, done) => {
        const email = profile.emails?.[0]?.value;
        const name  = profile.displayName;
        const picture = profile.photos?.[0]?.value;
        if (!email) return done(new Error('No email from Google'));
        done(null, { email, name, picture });
    }));

    passport.serializeUser((user, done) => done(null, user));
    passport.deserializeUser((obj, done) => done(null, obj));

    app.use(passport.initialize());

    app.get('/auth/google', passport.authenticate('google', {
        scope: ['profile', 'email']
    }));

    app.get('/auth/google/callback',
        passport.authenticate('google', { session: false, failureRedirect: '/app.html#login' }),
        (req, res) => {
            const { email, name, picture } = req.user;

            // Generar código de verificación
            const code = generateCode();

            // Invalidar códigos anteriores para este correo
            db.run('UPDATE verification_codes SET used = 1 WHERE email = ?', [email], (err) => {
                // Guardar nuevo código
                db.run(
                    'INSERT INTO verification_codes (email, code, expires_at) VALUES (?, ?, ?)',
                    [email, code, expiresIn15Min()],
                    (err2) => {
                        // Enviar correo con el código
                        sendVerificationEmail(email, code).catch(console.error);

                        // Crear token temporal (10 min) con datos de Google
                        const tempToken = jwt.sign(
                            { email, name, picture, type: 'google_verify' },
                            JWT_SECRET,
                            { expiresIn: '10m' }
                        );

                        // Redirigir a página de verificación
                        res.redirect(`/app.html#google-verify&temp=${tempToken}&email=${encodeURIComponent(email)}`);
                    }
                );
            });
        }
    );
}

/* ══════════
   BASE DE DATOS
   ══════════ */

const dbExists = fs.existsSync(DB_FILE);
const db = new sqlite3.Database(DB_FILE, err => {
    if (err) console.error('[DB] Error al abrir la base de datos:', err.message);
    else     console.log('[DB] Base de datos conectada:', DB_FILE);
});

db.serialize(() => {

    /* Activar claves foráneas */
    db.run('PRAGMA foreign_keys = ON');

    /* ── Tabla: usuarios base ───────────────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        email        TEXT    UNIQUE NOT NULL,
        password     TEXT    NOT NULL,
        name         TEXT    NOT NULL,
        role         TEXT    DEFAULT NULL,
            -- Valores: 'worker' | 'client' | 'company' | NULL (sin asignar)
        is_verified  INTEGER DEFAULT 0,
            -- 0 = pendiente, 1 = verificado
        status       TEXT    DEFAULT 'available',
            -- 'available' | 'busy' | 'unavailable'  (usado por trabajadores)
        avatar_url   TEXT    DEFAULT NULL,
        created_at   TEXT    DEFAULT (datetime('now'))
    `);

    /* ── Tabla: códigos de verificación por correo ─────────── */
    db.run(`CREATE TABLE IF NOT EXISTS verification_codes (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        email      TEXT NOT NULL,
        code       TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used       INTEGER DEFAULT 0
    )`);

    /* ── Tabla: perfil de trabajador ────────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS worker_profiles (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        full_name   TEXT NOT NULL,
        cedula      TEXT DEFAULT NULL,       -- Opcional (privacidad)
        university  TEXT NOT NULL,
        degree      TEXT NOT NULL,           -- Carrera / título
        work_type   TEXT NOT NULL,           -- Ej: "Plomero", "Electricista"
        bio         TEXT DEFAULT NULL,       -- Descripción breve
        location    TEXT NOT NULL,           -- Zona de Bocas del Toro
        facebook    TEXT DEFAULT NULL,
        instagram   TEXT DEFAULT NULL,
        whatsapp    TEXT DEFAULT NULL,       -- Opcional
        updated_at  TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: perfil de solicitante (busca trabajador) ─────── */
    db.run(`CREATE TABLE IF NOT EXISTS client_profiles (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id      INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        full_name    TEXT NOT NULL,
        location     TEXT NOT NULL,          -- Zona de Bocas del Toro
        work_needed  TEXT DEFAULT NULL,      -- Tipo de trabajo que necesita
        facebook     TEXT DEFAULT NULL,
        instagram    TEXT DEFAULT NULL,
        whatsapp    TEXT DEFAULT NULL,
        updated_at   TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: perfil de empresa ───────────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS company_profiles (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id        INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        company_name   TEXT NOT NULL,
        location       TEXT NOT NULL,
        service_needed TEXT DEFAULT NULL,
        facebook       TEXT DEFAULT NULL,
        instagram      TEXT DEFAULT NULL,
        whatsapp       TEXT DEFAULT NULL,
        updated_at     TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: solicitudes de trabajo ─────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS job_requests (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        worker_id   INTEGER DEFAULT NULL REFERENCES users(id),
        title       TEXT NOT NULL,
        description TEXT NOT NULL,
        work_type   TEXT NOT NULL,
        location    TEXT NOT NULL,
        status      TEXT DEFAULT 'available',
            -- 'available' | 'in_progress' | 'completed'
        created_at  TEXT DEFAULT (datetime('now')),
        updated_at  TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: reseñas ───────────────────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS reviews (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        reviewer_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        worker_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        job_request_id INTEGER REFERENCES job_requests(id),
        rating         INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
        comment        TEXT DEFAULT NULL,
        created_at     TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: notificaciones ─────────────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS notifications (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        type       TEXT NOT NULL,
        title      TEXT NOT NULL,
        message    TEXT NOT NULL,
        data       TEXT DEFAULT NULL,
        is_read    INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: publicaciones laborales ─────────────────────── */
    db.run(`CREATE TABLE IF NOT EXISTS listings (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER REFERENCES users(id),
        type        TEXT NOT NULL,
        title       TEXT NOT NULL,
        description TEXT NOT NULL,
        contact     TEXT NOT NULL,
        created_at  TEXT DEFAULT (datetime('now'))
    `);

    /* ── Tabla: solicitudes pendientes (trabajador ocupado) ── */
    db.run(`CREATE TABLE IF NOT EXISTS pending_requests (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        worker_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        request_id  INTEGER NOT NULL REFERENCES job_requests(id) ON DELETE CASCADE,
        client_name TEXT NOT NULL,
        title       TEXT NOT NULL,
        work_type   TEXT NOT NULL,
        location    TEXT NOT NULL,
        created_at  TEXT DEFAULT (datetime('now'))
    `);

    /* ── Datos de prueba (solo en base de datos nueva) ──────── */
    if (!dbExists) {
        console.log('[DB] Base de datos nueva — insertando datos de prueba...');
        const hash = bcrypt.hashSync('1234', 10);
        db.run(
            `INSERT INTO users (email, password, name, role, is_verified) VALUES (?, ?, ?, ?, ?)`,
            ['admin@boscasexpress.com', hash, 'Administrador', 'worker', 1]
        );
        console.log('[DB] Usuario de prueba: admin@boscasexpress.com / 1234');
    }
});

/* ══════════
   HELPERS
   ══════════ */

/** Genera un código numérico aleatorio de 6 dígitos */
function generateCode() {
    return String(Math.floor(100000 + Math.random() * 900000));
}

/** Devuelve la fecha/hora de expiración 15 minutos en el futuro (ISO) */
function expiresIn15Min() {
    const d = new Date();
    d.setMinutes(d.getMinutes() + 15);
    return d.toISOString();
}

/* ══════════
   SOCKET.IO — NOTIFICACIONES EN TIEMPO REAL
   ══════════ */

/** Mapa userId → socketId para enviar a usuarios específicos */
const userSockets = new Map();

io.on('connection', (socket) => {
    // El cliente envía su userId al conectarse
    socket.on('register', (userId) => {
        if (userId) {
            userSockets.set(String(userId), socket.id);
            console.log(`[socket] Usuario ${userId} conectado (${socket.id})`);
        }
    });

    socket.on('disconnect', () => {
        // Limpiar el mapa al desconectarse
        for (const [uid, sid] of userSockets.entries()) {
            if (sid === socket.id) {
                userSockets.delete(uid);
                break;
            }
        }
    });
});

/**
 * Envía una notificación en tiempo real a un usuario específico
 * y la guarda en la base de datos.
 */
async function notifyUser(userId, type, title, message, data = null) {
    return new Promise((resolve, reject) => {
        db.run(
            `INSERT INTO notifications (user_id, type, title, message, data)
             VALUES (?, ?, ?, ?, ?)`,
            [userId, type, title, message, data ? JSON.stringify(data) : null],
            function(err) {
                if (err) { reject(err); return; }

                const notif = {
                    id: this.lastID, type, title, message,
                    data, is_read: 0,
                    created_at: new Date().toISOString()
                };

                // Enviar en tiempo real si el usuario está conectado
                const socketId = userSockets.get(String(userId));
                if (socketId) {
                    io.to(socketId).emit('notification', notif);
                    console.log(`[socket] Notif enviada a usuario ${userId}`);
                }
                resolve(notif);
            }
        );
    });
}

/* ══════════
   MIDDLEWARE JWT
   ══════════ */

function authenticateToken(req, res, next) {
    const authHeader = req.headers.authorization;
    const token      = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Token no proporcionado.' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ message: 'Token inválido o expirado.' });
        req.user = user;
        next();
    });
}

/* ══════════
   RUTAS — AUTENTICACIÓN
   ══════════ */

/**
 * POST /api/register
 * Registra un nuevo usuario y envía código de verificación al correo.
 */
app.post('/api/register', async (req, res) => {
    const { email, password, name } = req.body;

    if (!email || !password || !name) {
        return res.status(400).json({ message: 'Nombre, correo y contraseña son obligatorios.' });
    }

    // Validación básica de formato de correo
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ message: 'El correo no tiene un formato válido.' });
    }

    if (password.length < 6) {
        return res.status(400).json({ message: 'La contraseña debe tener al menos 6 caracteres.' });
    }

    try {
        // Verificar si el correo ya está registrado
        const existing = await new Promise((resolve, reject) => {
            db.get('SELECT id, is_verified FROM users WHERE email = ?', [email], (err, row) => {
                if (err) reject(err); else resolve(row);
            });
        });

        if (existing) {
            if (existing.is_verified) {
                return res.status(409).json({ message: 'Este correo ya tiene una cuenta registrada.' });
            }
            // Correo registrado pero no verificado → reenviar código
        } else {
            // Crear usuario nuevo (sin verificar)
            const hash = bcrypt.hashSync(password, 10);
            await new Promise((resolve, reject) => {
                db.run(
                    'INSERT INTO users (email, password, name) VALUES (?, ?, ?)',
                    [email, hash, name],
                    (err) => { if (err) reject(err); else resolve(); }
                );
            });
        }

        // Invalidar códigos anteriores para este correo
        await new Promise((resolve, reject) => {
            db.run('UPDATE verification_codes SET used = 1 WHERE email = ?', [email],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        // Generar y guardar nuevo código
        const code = generateCode();
        await new Promise((resolve, reject) => {
            db.run(
                'INSERT INTO verification_codes (email, code, expires_at) VALUES (?, ?, ?)',
                [email, code, expiresIn15Min()],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        // Enviar correo
        await sendVerificationEmail(email, code);

        res.status(201).json({
            message: 'Cuenta creada. Revisa tu correo para obtener el código de verificación.',
            email   // Devolvemos el email para que el frontend sepa a quién verificar
        });

    } catch (error) {
        console.error('[register] Error:', error.message);
        res.status(500).json({ message: 'Error interno. Intenta nuevamente.' });
    }
});

/**
 * POST /api/verify-email
 * Verifica el código de 6 dígitos y activa la cuenta.
 */
app.post('/api/verify-email', async (req, res) => {
    const { email, code } = req.body;

    if (!email || !code) {
        return res.status(400).json({ message: 'Correo y código son obligatorios.' });
    }

    try {
        // Buscar código válido (no usado y no expirado)
        const record = await new Promise((resolve, reject) => {
            db.get(
                `SELECT id FROM verification_codes
                 WHERE email = ? AND code = ? AND used = 0
                 AND expires_at > datetime('now')`,
                [email, String(code)],
                (err, row) => { if (err) reject(err); else resolve(row); }
            );
        });

        if (!record) {
            return res.status(400).json({
                message: 'Código incorrecto o expirado. Puedes solicitar uno nuevo.'
            });
        }

        // Marcar código como usado
        await new Promise((resolve, reject) => {
            db.run('UPDATE verification_codes SET used = 1 WHERE id = ?', [record.id],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        // Activar la cuenta
        await new Promise((resolve, reject) => {
            db.run('UPDATE users SET is_verified = 1 WHERE email = ?', [email],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        // Obtener datos del usuario para devolver el token
        const user = await new Promise((resolve, reject) => {
            db.get('SELECT id, email, name, role, status FROM users WHERE email = ?', [email],
                (err, row) => { if (err) reject(err); else resolve(row); }
            );
        });

        // Enviar bienvenida
        sendWelcomeEmail(email, user.name).catch(console.error);

        const token = jwt.sign(
            { id: user.id, email: user.email, name: user.name, role: user.role },
            JWT_SECRET,
            { expiresIn: TOKEN_EXPIRY }
        );

        res.json({
            message: '¡Cuenta verificada! Bienvenido a BoscasExpress.',
            user: { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status },
            token
        });

    } catch (error) {
        console.error('[verify-email] Error:', error.message);
        res.status(500).json({ message: 'Error interno. Intenta nuevamente.' });
    }
});

/**
 * POST /api/resend-code
 * Reenvía un nuevo código de verificación.
 */
app.post('/api/resend-code', async (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: 'El correo es obligatorio.' });

    try {
        // Verificar si el usuario ya existe
        const user = await new Promise((resolve, reject) => {
            db.get('SELECT id, is_verified FROM users WHERE email = ?', [email],
                (err, row) => { if (err) reject(err); else resolve(row); }
            );
        });

        // Si el usuario existe y ya está verificado, no enviar código
        if (user && user.is_verified) {
            return res.status(400).json({ message: 'Esta cuenta ya está verificada.' });
        }

        // Invalidar códigos anteriores
        await new Promise((resolve, reject) => {
            db.run('UPDATE verification_codes SET used = 1 WHERE email = ?', [email],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        const code = generateCode();
        await new Promise((resolve, reject) => {
            db.run(
                'INSERT INTO verification_codes (email, code, expires_at) VALUES (?, ?, ?)',
                [email, code, expiresIn15Min()],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        await sendVerificationEmail(email, code);
        res.json({ message: 'Nuevo código enviado. Revisa tu correo.' });

    } catch (error) {
        console.error('[resend-code] Error:', error.message);
        res.status(500).json({ message: 'Error interno. Intenta nuevamente.' });
    }
});

/**
 * POST /api/login
 * Inicia sesión. Solo permite cuentas verificadas.
 */
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: 'Correo y contraseña son obligatorios.' });
    }

    db.get(
        'SELECT id, email, password, name, role, is_verified, status FROM users WHERE email = ?',
        [email],
        (err, user) => {
            if (err) {
                console.error('[login] Error:', err.message);
                return res.status(500).json({ message: 'Error interno del servidor.' });
            }

            if (!user) {
                return res.status(401).json({ message: 'Correo o contraseña incorrectos.' });
            }

            if (!user.is_verified) {
                return res.status(403).json({
                    message: 'Tu cuenta aún no ha sido verificada. Revisa tu correo.',
                    needsVerification: true,
                    email: user.email
                });
            }

            const validPassword = bcrypt.compareSync(password, user.password);
            if (!validPassword) {
                return res.status(401).json({ message: 'Correo o contraseña incorrectos.' });
            }

            const authUser = { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status };
            const token    = jwt.sign(authUser, JWT_SECRET, { expiresIn: TOKEN_EXPIRY });

            res.json({ user: authUser, token });
        }
    );
});

/* ══════════
   RUTAS — PERFIL DEL USUARIO AUTENTICADO
   ══════════ */

/** GET /api/me — Datos del usuario actual */
app.get('/api/me', authenticateToken, (req, res) => {
    db.get(
        'SELECT id, email, name, role, status, avatar_url, created_at FROM users WHERE id = ?',
        [req.user.id],
        (err, user) => {
            if (err || !user) return res.status(404).json({ message: 'Usuario no encontrado.' });
            res.json(user);
        }
    );
});

/** PUT /api/me/role — Asignar o cambiar rol */
app.put('/api/me/role', authenticateToken, (req, res) => {
    const { role } = req.body;
    const validRoles = ['worker', 'client', 'company'];

    if (!validRoles.includes(role)) {
        return res.status(400).json({ message: 'Rol inválido. Debe ser: worker, client o company.' });
    }

    db.run('UPDATE users SET role = ? WHERE id = ?', [role, req.user.id], function(err) {
        if (err) return res.status(500).json({ message: 'No se pudo actualizar el rol.' });
        res.json({ message: 'Rol actualizado.', role });
    });
});

/** PUT /api/me/status — Cambiar estado del trabajador */
app.put('/api/me/status', authenticateToken, async (req, res) => {
    const { status } = req.body;
    const validStatuses = ['available', 'busy', 'unavailable'];

    if (!validStatuses.includes(status)) {
        return res.status(400).json({ message: 'Estado inválido. Opciones: available, busy, unavailable.' });
    }

    // Obtener estado anterior antes de actualizar
    db.get('SELECT status FROM users WHERE id = ?', [req.user.id], async (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al obtener estado actual.' });
        const oldStatus = row?.status || 'available';

        db.run('UPDATE users SET status = ? WHERE id = ?', [status, req.user.id], async function(err) {
            if (err) return res.status(500).json({ message: 'No se pudo actualizar el estado.' });

            // Si pasó de busy a available → enviar notificaciones pendientes
            if (oldStatus === 'busy' && status === 'available') {
                try {
                    const pending = await new Promise((resolve, reject) => {
                        db.all('SELECT * FROM pending_requests WHERE worker_id = ?', [req.user.id], (err, rows) => {
                            if (err) reject(err); else resolve(rows || []);
                        });
                    });

                    for (const p of pending) {
                        await notifyUser(req.user.id, 'new_request',
                            '📋 Solicitud pendiente',
                            `${p.client_name} te solicitó para: ${p.work_type} en ${p.location}`,
                            { request_id: p.request_id, client_name: p.client_name, work_type: p.work_type, location: p.location }
                        );
                    }

                    // Limpiar solicitudes pendientes procesadas
                    db.run('DELETE FROM pending_requests WHERE worker_id = ?', [req.user.id]);
                } catch (e) {
                    console.error('[status] Error al procesar pendientes:', e.message);
                }
            }

            res.json({ message: 'Estado actualizado.', status });
        });
    });
});

/** DELETE /api/me — Eliminar cuenta propia */
app.delete('/api/me', authenticateToken, (req, res) => {
    db.run('DELETE FROM users WHERE id = ?', [req.user.id], function(err) {
        if (err) return res.status(500).json({ message: 'No se pudo eliminar la cuenta.' });
        res.json({ message: 'Cuenta eliminada correctamente.' });
    });
});

/** POST /api/me/avatar — Subir foto de perfil */
app.post('/api/me/avatar', authenticateToken, upload.single('avatar'), async (req, res) => {
    if (!req.file) return res.status(400).json({ message: 'No se recibió ninguna imagen.' });

    const avatarUrl = `/uploads/${req.file.filename}`;

    // Eliminar avatar anterior si existe
    db.get('SELECT avatar_url FROM users WHERE id = ?', [req.user.id], (err, row) => {
        if (row?.avatar_url) {
            const oldPath = path.join(__dirname, row.avatar_url);
            if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
        }

        db.run('UPDATE users SET avatar_url = ? WHERE id = ?', [avatarUrl, req.user.id], function(err) {
            if (err) return res.status(500).json({ message: 'Error al guardar el avatar.' });
            res.json({ message: 'Foto de perfil actualizada.', avatar_url: avatarUrl });
        });
    });
});

/* ══════════
   RUTAS — PERFILES SEGÚN ROL
   ══════════ */

/** GET /api/profile/worker — Obtener perfil del trabajador autenticado */
app.get('/api/profile/worker', authenticateToken, (req, res) => {
    db.get('SELECT * FROM worker_profiles WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err)  return res.status(500).json({ message: 'Error al obtener perfil.' });
        if (!row) return res.status(404).json({ message: 'Perfil no encontrado.' });
        res.json(row);
    });
});

/** GET /api/profile/client — Obtener perfil del solicitante autenticado */
app.get('/api/profile/client', authenticateToken, (req, res) => {
    db.get('SELECT * FROM client_profiles WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err)  return res.status(500).json({ message: 'Error al obtener perfil.' });
        if (!row) return res.status(404).json({ message: 'Perfil no encontrado.' });
        res.json(row);
    });
});

/** GET /api/profile/company — Obtener perfil de empresa autenticada */
app.get('/api/profile/company', authenticateToken, (req, res) => {
    db.get('SELECT * FROM company_profiles WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err)  return res.status(500).json({ message: 'Error al obtener perfil.' });
        if (!row) return res.status(404).json({ message: 'Perfil no encontrado.' });
        res.json(row);
    });
});

/** POST /api/profile/worker — Crear o actualizar perfil de trabajador */
app.post('/api/profile/worker', authenticateToken, (req, res) => {
    const { full_name, cedula, university, degree, work_type, bio, location, facebook, instagram, whatsapp } = req.body;

    if (!full_name || !university || !degree || !work_type || !location) {
        return res.status(400).json({ message: 'Nombre, universidad, carrera, tipo de trabajo y ubicación son obligatorios.' });
    }
    if (!facebook && !instagram) {
        return res.status(400).json({ message: 'Debes proporcionar al menos una red social (Facebook o Instagram).' });
    }

    db.run(`
        INSERT INTO worker_profiles (user_id, full_name, cedula, university, degree, work_type, bio, location, facebook, instagram, whatsapp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            full_name = excluded.full_name, cedula = excluded.cedula,
            university = excluded.university, degree = excluded.degree,
            work_type = excluded.work_type, bio = excluded.bio,
            location = excluded.location, facebook = excluded.facebook,
            instagram = excluded.instagram, whatsapp = excluded.whatsapp,
            updated_at = datetime('now')
    `, [req.user.id, full_name, cedula||null, university, degree, work_type, bio||null, location, facebook||null, instagram||null, whatsapp||null],
    function(err) {
        if (err) { console.error('[profile/worker]', err); return res.status(500).json({ message: 'Error al guardar el perfil.' }); }
        // Actualizar rol en users
        db.run('UPDATE users SET role = ? WHERE id = ?', ['worker', req.user.id]);
        res.json({ message: 'Perfil de trabajador guardado.' });
    });
});

/** POST /api/profile/client — Crear o actualizar perfil de solicitante */
app.post('/api/profile/client', authenticateToken, (req, res) => {
    const { full_name, location, work_needed, facebook, instagram, whatsapp } = req.body;

    if (!full_name || !location) {
        return res.status(400).json({ message: 'Nombre y ubicación son obligatorios.' });
    }
    if (!facebook && !instagram) {
        return res.status(400).json({ message: 'Debes proporcionar al menos una red social.' });
    }

    db.run(`
        INSERT INTO client_profiles (user_id, full_name, location, work_needed, facebook, instagram, whatsapp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            full_name = excluded.full_name, location = excluded.location,
            work_needed = excluded.work_needed, facebook = excluded.facebook,
            instagram = excluded.instagram, whatsapp = excluded.whatsapp,
            updated_at = datetime('now')
    `, [req.user.id, full_name, location, work_needed||null, facebook||null, instagram||null, whatsapp||null],
    function(err) {
        if (err) { console.error('[profile/client]', err); return res.status(500).json({ message: 'Error al guardar el perfil.' }); }
        db.run('UPDATE users SET role = ? WHERE id = ?', ['client', req.user.id]);
        res.json({ message: 'Perfil de solicitante guardado.' });
    });
});

/** POST /api/profile/company — Crear o actualizar perfil de empresa */
app.post('/api/profile/company', authenticateToken, (req, res) => {
    const { company_name, location, service_needed, facebook, instagram, whatsapp } = req.body;

    if (!company_name || !location) {
        return res.status(400).json({ message: 'Nombre de empresa y ubicación son obligatorios.' });
    }
    if (!facebook && !instagram) {
        return res.status(400).json({ message: 'Debes proporcionar al menos una red social.' });
    }

    db.run(`
        INSERT INTO company_profiles (user_id, company_name, location, service_needed, facebook, instagram, whatsapp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            company_name = excluded.company_name, location = excluded.location,
            service_needed = excluded.service_needed, facebook = excluded.facebook,
            instagram = excluded.instagram, whatsapp = excluded.whatsapp,
            updated_at = datetime('now')
    `, [req.user.id, company_name, location, service_needed||null, facebook||null, instagram||null, whatsapp||null],
    function(err) {
        if (err) { console.error('[profile/company]', err); return res.status(500).json({ message: 'Error al guardar el perfil.' }); }
        db.run('UPDATE users SET role = ? WHERE id = ?', ['company', req.user.id]);
        res.json({ message: 'Perfil de empresa guardado.' });
    });
});

/* ══════════
   RUTAS — DIRECTORIO DE TRABAJADORES
   ══════════ */

/** GET /api/workers — Listar trabajadores (con filtros opcionales) */
app.get('/api/workers', (req, res) => {
    const { work_type, location } = req.query;

    let query = `
        SELECT u.id, u.name, u.status, u.avatar_url,
               wp.full_name, wp.work_type, wp.bio, wp.location,
               wp.university, wp.degree, wp.facebook, wp.instagram,
               COALESCE(AVG(r.rating), 0) AS avg_rating,
               COUNT(r.id) AS review_count
        FROM users u
        JOIN worker_profiles wp ON wp.user_id = u.id
        LEFT JOIN reviews r ON r.worker_id = u.id
        WHERE u.role = 'worker' AND u.is_verified = 1
    `;
    const params = [];

    if (work_type) { query += ' AND wp.work_type LIKE ?'; params.push(`%${work_type}%`); }
    if (location)  { query += ' AND wp.location  LIKE ?'; params.push(`%${location}%`);  }

    query += ' GROUP BY u.id ORDER BY avg_rating DESC';

    db.all(query, params, (err, rows) => {
        if (err) { console.error('[workers GET]', err); return res.status(500).json({ message: 'Error al obtener trabajadores.' }); }
        res.json(rows);
    });
});

/** GET /api/workers/available — Trabajadores disponibles */
app.get('/api/workers/available', (req, res) => {
    db.all(
        `SELECT u.id, u.name, u.status, u.avatar_url,
                wp.full_name, wp.work_type, wp.bio, wp.location,
                wp.university, wp.degree, wp.facebook, wp.instagram,
                COALESCE(AVG(r.rating), 0) AS avg_rating,
                COUNT(r.id) AS review_count
         FROM users u
         JOIN worker_profiles wp ON wp.user_id = u.id
         LEFT JOIN reviews r ON r.worker_id = u.id
         WHERE u.role = 'worker' AND u.is_verified = 1 AND u.status = 'available'
         GROUP BY u.id
         ORDER BY avg_rating DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener trabajadores.' });
            res.json(rows || []);
        }
    );
});

/** GET /api/workers/:id — Perfil público de un trabajador */
app.get('/api/workers/:id', (req, res) => {
    db.get(`
        SELECT u.id, u.name, u.status, u.avatar_url, u.created_at,
               wp.*,
               COALESCE(AVG(r.rating), 0) AS avg_rating,
               COUNT(r.id) AS review_count
        FROM users u
        JOIN worker_profiles wp ON wp.user_id = u.id
        LEFT JOIN reviews r ON r.worker_id = u.id
        WHERE u.id = ? AND u.role = 'worker'
        GROUP BY u.id
    `, [req.params.id], (err, row) => {
        if (err || !row) return res.status(404).json({ message: 'Trabajador no encontrado.' });
        res.json(row);
    });
});

/* ══════════
   RUTAS — SOLICITUDES DE TRABAJO
   ══════════ */

/** GET /api/requests/incoming — Solicitudes entrantes para trabajadores */
app.get('/api/requests/incoming', authenticateToken, (req, res) => {
    db.all(
        `SELECT jr.*, u.name AS client_name, u.email AS client_email
         FROM job_requests jr
         JOIN users u ON u.id = jr.client_id
         WHERE jr.worker_id = ? AND jr.status = 'available'
         ORDER BY jr.created_at DESC`,
        [req.user.id],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener solicitudes.' });
            res.json(rows);
        }
    );
});

/** GET /api/requests — Solicitudes del usuario autenticado */
app.get('/api/requests', authenticateToken, (req, res) => {
    db.all(
        `SELECT jr.*, u.name AS worker_name
         FROM job_requests jr
         LEFT JOIN users u ON u.id = jr.worker_id
         WHERE jr.client_id = ?
         ORDER BY jr.created_at DESC`,
        [req.user.id],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener solicitudes.' });
            res.json(rows);
        }
    );
});

/** POST /api/requests — Crear nueva solicitud */
app.post('/api/requests', authenticateToken, (req, res) => {
    const { title, description, work_type, location, worker_id } = req.body;

    if (!title || !description || !work_type || !location) {
        return res.status(400).json({ message: 'Todos los campos son obligatorios.' });
    }

    // Solicitud general (sin trabajador específico)
    if (!worker_id) {
        db.run(
            `INSERT INTO job_requests (client_id, title, description, work_type, location)
             VALUES (?, ?, ?, ?, ?)`,
            [req.user.id, title, description, work_type, location],
            function(err) {
                if (err) return res.status(500).json({ message: 'Error al crear la solicitud.' });
                res.status(201).json({ id: this.lastID, message: 'Solicitud publicada.' });
            }
        );
        return;
    }

    // Verificar que el trabajador existe y está verificado
    db.get('SELECT id, status FROM users WHERE id = ? AND role = ? AND is_verified = 1',
        [worker_id, 'worker'], (err, worker) => {
        if (err) return res.status(500).json({ message: 'Error al verificar trabajador.' });
        if (!worker) return res.status(404).json({ message: 'Trabajador no encontrado.' });

        // Trabajador no disponible → auto-rechazo
        if (worker.status === 'unavailable') {
            return res.status(409).json({ message: 'El trabajador no está disponible actualmente.' });
        }

        // Trabajador ocupado → guardar como pendiente
        if (worker.status === 'busy') {
            db.run(
                `INSERT INTO job_requests (client_id, title, description, work_type, location)
                 VALUES (?, ?, ?, ?, ?)`,
                [req.user.id, title, description, work_type, location],
                function(err) {
                    if (err) return res.status(500).json({ message: 'Error al crear la solicitud.' });
                    const requestId = this.lastID;
                    db.get('SELECT name FROM users WHERE id = ?', [req.user.id], (err, client) => {
                        db.run(
                            `INSERT INTO pending_requests (worker_id, request_id, client_name, title, work_type, location)
                             VALUES (?, ?, ?, ?, ?, ?)`,
                            [worker_id, requestId, client?.name || 'Cliente', title, work_type, location]
                        );
                        res.status(201).json({ id: requestId, message: 'El trabajador está ocupado. Se le notificará cuando esté disponible.' });
                    });
                }
            );
            return;
        }

        // Trabajador disponible → asignar y notificar
        db.run(
            `INSERT INTO job_requests (client_id, worker_id, title, description, work_type, location, status)
             VALUES (?, ?, ?, ?, ?, ?, 'in_progress')`,
            [req.user.id, worker_id, title, description, work_type, location],
            function(err) {
                if (err) return res.status(500).json({ message: 'Error al crear la solicitud.' });
                const requestId = this.lastID;
                db.get('SELECT name FROM users WHERE id = ?', [req.user.id], (err, client) => {
                    notifyUser(worker_id, 'new_request', 'Nueva solicitud de trabajo',
                        `${client?.name || 'Cliente'} te solicitó para: ${title}`,
                        { request_id: requestId, client_name: client?.name }
                    ).catch(e => console.error('[notify]', e));
                    res.status(201).json({ id: requestId, message: 'Solicitud enviada al trabajador.' });
                });
            }
        );
    });
});

/** PUT /api/requests/:id — Actualizar estado (in_progress / completed) */
app.put('/api/requests/:id', authenticateToken, (req, res) => {
    const { status, worker_id } = req.body;
    const validStatuses = ['available', 'in_progress', 'completed'];

    if (!validStatuses.includes(status)) {
        return res.status(400).json({ message: 'Estado inválido.' });
    }

    // Si se asigna un trabajador, verificar y notificar
    if (worker_id) {
        db.get('SELECT id, status FROM users WHERE id = ? AND role = ? AND is_verified = 1',
            [worker_id, 'worker'], (err, worker) => {
            if (err) return res.status(500).json({ message: 'Error al verificar trabajador.' });
            if (!worker) return res.status(404).json({ message: 'Trabajador no encontrado.' });

            if (worker.status === 'unavailable') {
                return res.status(409).json({ message: 'El trabajador no está disponible.' });
            }

            db.run(
                `UPDATE job_requests SET status = ?, worker_id = ?, updated_at = datetime('now')
                 WHERE id = ? AND client_id = ?`,
                [status, worker_id, req.params.id, req.user.id],
                function(err) {
                    if (err || this.changes === 0) return res.status(404).json({ message: 'Solicitud no encontrada.' });

                    if (worker.status === 'available') {
                        db.get('SELECT name FROM users WHERE id = ?', [req.user.id], (err, client) => {
                            notifyUser(worker_id, 'new_request', 'Nueva solicitud asignada',
                                `${client?.name || 'Cliente'} te asignó: ${req.body.title || 'trabajo'}`,
                                { request_id: req.params.id, client_name: client?.name }
                            ).catch(e => console.error('[notify]', e));
                        });
                    } else if (worker.status === 'busy') {
                        db.get('SELECT title FROM job_requests WHERE id = ?', [req.params.id], (err, reqData) => {
                            db.get('SELECT name FROM users WHERE id = ?', [req.user.id], (err, client) => {
                                db.run(
                                    `INSERT INTO pending_requests (worker_id, request_id, client_name, title, work_type, location)
                                     VALUES (?, ?, ?, ?, ?, ?)`,
                                        [worker_id, req.params.id, client?.name || 'Cliente',
                                         reqData?.title || 'Trabajo', req.body.work_type || '', req.body.location || '']
                                );
                            });
                        });
                    }

                    res.json({ message: 'Solicitud actualizada.', status });
                }
            );
        });
        return;
    }

    // Solo actualizar estado sin cambiar trabajador
    db.run(
        `UPDATE job_requests SET status = ?, updated_at = datetime('now')
         WHERE id = ? AND client_id = ?`,
        [status, req.params.id, req.user.id],
        function(err) {
            if (err || this.changes === 0) return res.status(404).json({ message: 'Solicitud no encontrada o sin permisos.' });

            // Si se marcó como completado, devolver datos para reseña
            if (status === 'completed') {
                db.get(
                    `SELECT jr.id, jr.worker_id, jr.title, u.name AS worker_name
                     FROM job_requests jr
                     LEFT JOIN users u ON u.id = jr.worker_id
                     WHERE jr.id = ?`,
                    [req.params.id],
                    (err2, row) => {
                        if (err2 || !row) return res.json({ message: 'Estado actualizado.', status });
                        res.json({ message: 'Estado actualizado.', status, review: row });
                    }
                );
                return;
            }

            res.json({ message: 'Estado actualizado.', status });
        }
    );
});

/** DELETE /api/requests/:id — Eliminar solicitud */
app.delete('/api/requests/:id', authenticateToken, (req, res) => {
    db.run(
        'DELETE FROM job_requests WHERE id = ? AND client_id = ?',
        [req.params.id, req.user.id],
        function(err) {
            if (err || this.changes === 0) return res.status(404).json({ message: 'Solicitud no encontrada.' });
            res.json({ message: 'Solicitud eliminada.' });
        }
    );
});

/** PUT /api/requests/:id/accept — Aceptar solicitud (trabajador) */
app.put('/api/requests/:id/accept', authenticateToken, (req, res) => {
    if (req.user.role !== 'worker') {
        return res.status(403).json({ message: 'Solo los trabajadores pueden aceptar solicitudes.' });
    }

    db.get('SELECT * FROM job_requests WHERE id = ? AND worker_id = ? AND status = ?',
        [req.params.id, req.user.id, 'available'], (err, request) => {
        if (err) return res.status(500).json({ message: 'Error al buscar la solicitud.' });
        if (!request) return res.status(404).json({ message: 'Solicitud no encontrada o ya procesada.' });

        db.run(
            `UPDATE job_requests SET status = 'in_progress', updated_at = datetime('now')
             WHERE id = ?`,
            [req.params.id],
            function(err) {
                if (err) return res.status(500).json({ message: 'Error al aceptar la solicitud.' });

                // Notificar al cliente
                db.get('SELECT name FROM users WHERE id = ?', [request.client_id], (err, client) => {
                    notifyUser(request.client_id, 'request_accepted', 'Solicitud aceptada',
                        `${req.user.name} ha aceptado tu solicitud: ${request.title}`,
                        { request_id: request.id, worker_name: req.user.name }
                    ).catch(e => console.error('[notify]', e));
                });

                res.json({ message: 'Solicitud aceptada.' });
            }
        );
    });
});

/** DELETE /api/requests/:id/reject — Rechazar solicitud (trabajador) */
app.delete('/api/requests/:id/reject', authenticateToken, (req, res) => {
    if (req.user.role !== 'worker') {
        return res.status(403).json({ message: 'Solo los trabajadores pueden rechazar solicitudes.' });
    }

    db.get('SELECT * FROM job_requests WHERE id = ? AND worker_id = ? AND status = ?',
        [req.params.id, req.user.id, 'available'], (err, request) => {
        if (err) return res.status(500).json({ message: 'Error al buscar la solicitud.' });
        if (!request) return res.status(404).json({ message: 'Solicitud no encontrada o ya procesada.' });

        // Notificar al cliente antes de eliminar
        db.get('SELECT name FROM users WHERE id = ?', [request.client_id], (err, client) => {
            notifyUser(request.client_id, 'request_rejected', 'Solicitud rechazada',
                `${req.user.name} ha rechazado tu solicitud: ${request.title}`,
                { request_id: request.id, worker_name: req.user.name }
            ).catch(e => console.error('[notify]', e));

            db.run('DELETE FROM job_requests WHERE id = ?', [req.params.id], function(err) {
                if (err) return res.status(500).json({ message: 'Error al rechazar la solicitud.' });
                res.json({ message: 'Solicitud rechazada.' });
            });
        });
    });
});

/* ══════════
   RUTAS — RESEÑAS
   ══════════ */

/** POST /api/reviews — Dejar reseña a un trabajador */
app.post('/api/reviews', authenticateToken, (req, res) => {
    const { worker_id, job_request_id, rating, comment } = req.body;

    if (!worker_id || !rating) {
        return res.status(400).json({ message: 'worker_id y rating son obligatorios.' });
    }
    if (rating < 1 || rating > 5) {
        return res.status(400).json({ message: 'La calificación debe ser entre 1 y 5.' });
    }

    db.run(
        `INSERT INTO reviews (reviewer_id, worker_id, job_request_id, rating, comment)
         VALUES (?, ?, ?, ?, ?)`,
        [req.user.id, worker_id, job_request_id||null, rating, comment||null],
        function(err) {
            if (err) return res.status(500).json({ message: 'Error al guardar la reseña.' });
            res.status(201).json({ id: this.lastID, message: 'Reseña publicada.' });
        }
    );
});

/** GET /api/reviews/check/:workerId/:jobId — Verificar si ya dejó reseña */
app.get('/api/reviews/check/:workerId/:jobId', authenticateToken, (req, res) => {
    db.get(
        'SELECT id FROM reviews WHERE reviewer_id = ? AND worker_id = ? AND job_request_id = ?',
        [req.user.id, req.params.workerId, req.params.jobId],
        (err, row) => {
            if (err) return res.status(500).json({ message: 'Error.' });
            res.json({ already_reviewed: !!row });
        }
    );
});

/** GET /api/requests/completed — Trabajos completados del usuario (para dejar reseña) */
app.get('/api/requests/completed', authenticateToken, (req, res) => {
    db.all(
        `SELECT jr.*, u.name AS worker_name, u.id AS worker_user_id,
                wp.work_type, wp.full_name AS worker_full_name
         FROM job_requests jr
         JOIN users u ON u.id = jr.worker_id
         LEFT JOIN worker_profiles wp ON wp.user_id = jr.worker_id
         WHERE jr.client_id = ? AND jr.status = 'completed'
         ORDER BY jr.updated_at DESC`,
        [req.user.id],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener trabajos.' });
            res.json(rows);
        }
    );
});

/** GET /api/reviews/:workerId — Reseñas de un trabajador */
app.get('/api/reviews/:workerId', (req, res) => {
    db.all(
        `SELECT r.rating, r.comment, r.created_at, u.name AS reviewer_name
         FROM reviews r
         JOIN users u ON u.id = r.reviewer_id
         WHERE r.worker_id = ?
         ORDER BY r.created_at DESC`,
        [req.params.workerId],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener reseñas.' });
            res.json(rows);
        }
    );
});

/* ══════════
   RUTAS — GOOGLE VERIFY
   ════════ */

/** POST /api/google-verify — Verificar código y crear sesión Google */
app.post('/api/google-verify', async (req, res) => {
    const { temp_token, code } = req.body;

    if (!temp_token || !code) {
        return res.status(400).json({ message: 'Token temporal y código son obligatorios.' });
    }

    try {
        // 1. Verificar token temporal
        const decoded = jwt.verify(temp_token, JWT_SECRET);
        if (decoded.type !== 'google_verify') {
            return res.status(400).json({ message: 'Token inválido.' });
        }

        const { email, name, picture } = decoded;

        // 2. Verificar código
        const record = await new Promise((resolve, reject) => {
            db.get(
                `SELECT id FROM verification_codes
                 WHERE email = ? AND code = ? AND used = 0
                 AND expires_at > datetime('now')`,
                [email, String(code)],
                (err, row) => { if (err) reject(err); else resolve(row); }
            );
        });

        if (!record) {
            return res.status(400).json({ message: 'Código incorrecto o expirado.' });
        }

        // 3. Marcar código como usado
        await new Promise((resolve, reject) => {
            db.run('UPDATE verification_codes SET used = 1 WHERE id = ?', [record.id],
                (err) => { if (err) reject(err); else resolve(); }
            );
        });

        // 4. Buscar o crear usuario
        const existing = await new Promise((resolve, reject) => {
            db.get('SELECT id, email, name, role, status, is_verified FROM users WHERE email = ?',
                [email], (err, row) => { if (err) reject(err); else resolve(row); }
            );
        });

        let user;
        if (!existing) {
            // Crear usuario nuevo
            const fakePassword = bcrypt.hashSync(Math.random().toString(36), 10);
            const result = await new Promise((resolve, reject) => {
                db.run(
                    'INSERT INTO users (email, password, name, is_verified, avatar_url) VALUES (?, ?, ?, 1, ?)',
                    [email, fakePassword, name, picture || null],
                    function(err) { if (err) reject(err); else resolve(this); }
                );
            });
            user = { id: result.lastID, email, name, role: null, status: 'available', avatar_url: picture || null };
            sendWelcomeEmail(email, name).catch(console.error);
        } else {
            // Actualizar avatar si es necesario
            if (!existing.avatar_url && picture) {
                db.run('UPDATE users SET avatar_url = ? WHERE id = ?', [picture, existing.id]);
            }
            user = existing;
        }

        // 5. Generar JWT real y devolver
        const token = jwt.sign(user, JWT_SECRET, { expiresIn: TOKEN_EXPIRY });
        res.json({ user, token, message: '¡Bienvenido!' });

    } catch (error) {
        console.error('[google-verify] Error:', error.message);
        res.status(400).json({ message: 'Token inválido o expirado. Solicita un nuevo código.' });
    }
});

/* ══════════
   RUTAS — NOTIFICACIONES
   ════════ */

/** GET /api/notifications — Notificaciones del usuario */
app.get('/api/notifications', authenticateToken, (req, res) => {
    db.all(
        `SELECT * FROM notifications WHERE user_id = ?
         ORDER BY created_at DESC LIMIT 50`,
        [req.user.id],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener notificaciones.' });
            res.json(rows.map(r => ({ ...r, data: r.data ? JSON.parse(r.data) : null })));
        }
    );
});

/** GET /api/notifications/unread-count — Cantidad sin leer */
app.get('/api/notifications/unread-count', authenticateToken, (req, res) => {
    db.get(
        'SELECT COUNT(*) as count FROM notifications WHERE user_id = ? AND is_read = 0',
        [req.user.id],
        (err, row) => {
            if (err) return res.status(500).json({ message: 'Error.' });
            res.json({ count: row ? row.count : 0 });
        }
    );
});

/** PUT /api/notifications/:id/read — Marcar como leída */
app.put('/api/notifications/:id/read', authenticateToken, (req, res) => {
    db.run(
        'UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?',
        [req.params.id, req.user.id],
        (err) => {
            if (err) return res.status(500).json({ message: 'Error.' });
            res.json({ message: 'Marcada como leída.' });
        }
    );
});

/** PUT /api/notifications/read-all — Marcar todas como leídas */
app.put('/api/notifications/read-all', authenticateToken, (req, res) => {
    db.run(
        'UPDATE notifications SET is_read = 1 WHERE user_id = ?',
        [req.user.id],
        (err) => {
            if (err) return res.status(500).json({ message: 'Error.' });
            res.json({ message: 'Todas marcadas como leídas.' });
        }
    );
});

/* ══════════
   RUTAS — ESTADÍSTICAS
   ════════ */

/** GET /api/stats — Estadísticas del mercado laboral (público) */
app.get('/api/stats', (req, res) => {
    const queries = [
        { title: 'Trabajadores registrados', key: 'workers' },
        { title: 'Solicitudes activas', key: 'active_requests' },
        { title: 'Reseñas publicadas', key: 'reviews' },
        { title: 'Usuarios verificados', key: 'verified_users' },
    ];

    const sql = {
        workers: "SELECT COUNT(*) as value FROM users WHERE role = 'worker' AND is_verified = 1",
        active_requests: "SELECT COUNT(*) as value FROM job_requests WHERE status IN ('available', 'in_progress')",
        reviews: "SELECT COUNT(*) as value FROM reviews",
        verified_users: "SELECT COUNT(*) as value FROM users WHERE is_verified = 1",
    };

    const results = [];
    let done = 0;

    queries.forEach(q => {
        db.get(sql[q.key], [], (err, row) => {
            if (err) {
                results.push({ title: q.title, value: '—', detail: '' });
            } else {
                const count = row?.value || 0;
                let detail = '';
                if (q.key === 'workers') detail = 'Profesionales listos para trabajar';
                else if (q.key === 'active_requests') detail = 'Solicitudes pendientes o en curso';
                else if (q.key === 'reviews') detail = 'Calificaciones de clientes';
                else if (q.key === 'verified_users') detail = 'Cuentas verificadas';
                results.push({ title: q.title, value: count, detail });
            }
            done++;
            if (done === queries.length) {
                const sorted = queries.map(q => results.find(r => r.title === q.title));
                res.json(sorted);
            }
        });
    });
});

/* ══════════
   RUTAS — PUBLICACIONES LABORALES
   ════════ */

/** GET /api/listings — Listar publicaciones públicas */
app.get('/api/listings', (req, res) => {
    db.all(
        `SELECT l.*, u.name AS posted_by
         FROM listings l
         LEFT JOIN users u ON u.id = l.user_id
         ORDER BY l.created_at DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener publicaciones.' });
            res.json(rows || []);
        }
    );
});

/** POST /api/listings — Crear nueva publicación */
app.post('/api/listings', authenticateToken, (req, res) => {
    const { type, title, description, contact } = req.body;

    if (!type || !title || !description || !contact) {
        return res.status(400).json({ message: 'Todos los campos son obligatorios.' });
    }

    db.run(
        `INSERT INTO listings (user_id, type, title, description, contact)
         VALUES (?, ?, ?, ?, ?)`,
        [req.user.id, type, title, description, contact],
        function(err) {
            if (err) return res.status(500).json({ message: 'Error al crear la publicación.' });
            res.status(201).json({ id: this.lastID, message: 'Publicación creada.' });
        }
    );
});

/* ══════════
   RUTAS — VISTA PREVIA DE TRABAJO (APP.HOMEPAGE)
   ════════ */

/** GET /api/requests/incoming — Solicitudes entrantes para trabajadores */
app.get('/api/requests/incoming', authenticateToken, (req, res) => {
    db.all(
        `SELECT jr.*, u.name AS client_name, u.email AS client_email
         FROM job_requests jr
         JOIN users u ON u.id = jr.client_id
         WHERE jr.worker_id = ?
         ORDER BY jr.created_at DESC`,
        [req.user.id],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener solicitudes.' });
            res.json(rows);
        }
    );
});

/** GET /api/requests/available — Solicitudes de clientes disponibles */
app.get('/api/requests/available', (req, res) => {
    db.all(
        `SELECT jr.id, jr.title, jr.description, jr.work_type, jr.location,
                u.name AS client_name, jr.created_at
         FROM job_requests jr
         JOIN users u ON u.id = jr.client_id
         WHERE jr.status = 'available' AND u.role = 'client' AND jr.worker_id IS NULL
         ORDER BY jr.created_at DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener solicitudes.' });
            res.json(rows || []);
        }
    );
});

/** GET /api/requests/company — Solicitudes de empresas */
app.get('/api/requests/company', (req, res) => {
    db.all(
        `SELECT jr.id, jr.title, jr.description, jr.work_type, jr.location,
                u.name AS company_name, jr.created_at
         FROM job_requests jr
         JOIN users u ON u.id = jr.client_id
         WHERE jr.status = 'available' AND u.role = 'company'
         ORDER BY jr.created_at DESC`,
        [],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener solicitudes.' });
            res.json(rows || []);
        }
    );
});

/* RUTA 404 — debe ir al final */
app.use((req, res) => {
    if (req.path.startsWith('/api/')) {
        return res.status(404).json({ message: 'Ruta no encontrada.' });
    }
    res.status(404).sendFile(path.join(__dirname, '404.html'));
});

/* ARRANQUE */
httpServer.listen(PORT, () => {
    console.log(`\n[server] Servidor iniciado`);
    console.log(`[server]    Landing: http://localhost:${PORT}/`);
    console.log(`[server]    App: http://localhost:${PORT}/app.html`);
    console.log(`[server]    Puerto: ${PORT}\n`);
});
