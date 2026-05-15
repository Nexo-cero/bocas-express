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

/* ── Archivos subidos (avatars + verification docs) ─────────── */
const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR);
app.use('/uploads', express.static(UPLOADS_DIR));

const VERIFICATION_DIR = path.join(UPLOADS_DIR, 'verification');
if (!fs.existsSync(VERIFICATION_DIR)) fs.mkdirSync(VERIFICATION_DIR);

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

const verificationStorage = multer.diskStorage({
    destination: VERIFICATION_DIR,
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        const docType = req.body.doc_type || 'document';
        cb(null, `${docType}-${req.user?.id || 'unknown'}-${Date.now()}${ext}`);
    }
});
const uploadVerification = multer({
    storage: verificationStorage,
    limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
        cb(null, allowed.includes(file.mimetype));
    }
});

/* ── Rate Limiter ──────────────────────────────────── */
const rateLimitStore = new Map();

function rateLimit(maxAttempts, windowMs) {
    return (req, res, next) => {
        const ip = req.ip || req.connection.remoteAddress;
        const key = `${ip}:${req.path}`;
        const now = Date.now();

        if (!rateLimitStore.has(key)) rateLimitStore.set(key, []);

        const timestamps = rateLimitStore.get(key).filter(t => now - t < windowMs);

        if (timestamps.length >= maxAttempts) {
            return res.status(429).json({ message: 'Demasiados intentos. Intenta de nuevo en un minuto.' });
        }

        timestamps.push(now);
        rateLimitStore.set(key, timestamps);
        next();
    };
}

// Cleanup cada 5 minutos
setInterval(() => {
    const now = Date.now();
    for (const [key, timestamps] of rateLimitStore.entries()) {
        const valid = timestamps.filter(t => now - t < 300000);
        if (valid.length === 0) rateLimitStore.delete(key);
        else rateLimitStore.set(key, valid);
    }
}, 300000);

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

function initDB(callback) {
    db.run('PRAGMA foreign_keys = ON', (err) => {
        if (err) { console.error('[DB] Error PRAGMA:', err.message); return; }

        db.run(`CREATE TABLE IF NOT EXISTS users (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            email        TEXT    UNIQUE NOT NULL,
            password     TEXT    NOT NULL,
            name         TEXT    NOT NULL,
            role         TEXT    DEFAULT NULL,
            is_verified  INTEGER DEFAULT 0,
            status       TEXT    DEFAULT 'available',
            avatar_url   TEXT    DEFAULT NULL,
            created_at   TEXT    DEFAULT (datetime('now'))
        )`, (err) => {
            if (err) { console.error('[DB] Error CREATE users:', err.message); return; }

            db.run(`CREATE TABLE IF NOT EXISTS verification_codes (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                email      TEXT NOT NULL,
                code       TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used       INTEGER DEFAULT 0
            )`, (err) => {
                if (err) { console.error('[DB] Error CREATE verification_codes:', err.message); return; }

                db.run(`CREATE TABLE IF NOT EXISTS worker_profiles (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id     INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    full_name   TEXT NOT NULL,
                    cedula      TEXT DEFAULT NULL,
                    university  TEXT NOT NULL,
                    degree      TEXT NOT NULL,
                    work_type   TEXT NOT NULL,
                    bio         TEXT DEFAULT NULL,
                    location    TEXT NOT NULL,
                    facebook    TEXT DEFAULT NULL,
                    instagram   TEXT DEFAULT NULL,
                    whatsapp    TEXT DEFAULT NULL,
                    updated_at  TEXT DEFAULT (datetime('now'))
                )`, (err) => {
                    if (err) { console.error('[DB] Error CREATE worker_profiles:', err.message); return; }

                    db.run(`CREATE TABLE IF NOT EXISTS client_profiles (
                        id           INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id      INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        full_name    TEXT NOT NULL,
                        location     TEXT NOT NULL,
                        work_needed  TEXT DEFAULT NULL,
                        facebook     TEXT DEFAULT NULL,
                        instagram    TEXT DEFAULT NULL,
                        whatsapp    TEXT DEFAULT NULL,
                        updated_at   TEXT DEFAULT (datetime('now'))
                    )`, (err) => {
                        if (err) { console.error('[DB] Error CREATE client_profiles:', err.message); return; }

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
                        )`, (err) => {
                            if (err) { console.error('[DB] Error CREATE company_profiles:', err.message); return; }

                            db.run(`CREATE TABLE IF NOT EXISTS job_requests (
                                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                                client_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                worker_id   INTEGER DEFAULT NULL REFERENCES users(id),
                                title       TEXT NOT NULL,
                                description TEXT NOT NULL,
                                work_type   TEXT NOT NULL,
                                location    TEXT NOT NULL,
                                status      TEXT DEFAULT 'available',
                                created_at  TEXT DEFAULT (datetime('now')),
                                updated_at  TEXT DEFAULT (datetime('now'))
                            )`, (err) => {
                                if (err) { console.error('[DB] Error CREATE job_requests:', err.message); return; }

                                db.run(`CREATE TABLE IF NOT EXISTS reviews (
                                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                                    reviewer_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                    worker_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                    job_request_id INTEGER REFERENCES job_requests(id),
                                    rating         INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
                                    comment        TEXT DEFAULT NULL,
                                    created_at     TEXT DEFAULT (datetime('now'))
                                )`, (err) => {
                                    if (err) { console.error('[DB] Error CREATE reviews:', err.message); return; }

                                    db.run(`CREATE TABLE IF NOT EXISTS notifications (
                                        id         INTEGER PRIMARY KEY AUTOINCREMENT,
                                        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                        type       TEXT NOT NULL,
                                        title      TEXT NOT NULL,
                                        message    TEXT NOT NULL,
                                        data       TEXT DEFAULT NULL,
                                        is_read    INTEGER DEFAULT 0,
                                        created_at TEXT DEFAULT (datetime('now'))
                                    )`, (err) => {
                                        if (err) { console.error('[DB] Error CREATE notifications:', err.message); return; }

                                        db.run(`CREATE TABLE IF NOT EXISTS listings (
                                            id          INTEGER PRIMARY KEY AUTOINCREMENT,
                                            user_id     INTEGER REFERENCES users(id),
                                            type        TEXT NOT NULL,
                                            title       TEXT NOT NULL,
                                            description TEXT NOT NULL,
                                            contact     TEXT NOT NULL,
                                            created_at  TEXT DEFAULT (datetime('now'))
                                        )`, (err) => {
                                            if (err) { console.error('[DB] Error CREATE listings:', err.message); return; }

                                            db.run(`CREATE TABLE IF NOT EXISTS pending_requests (
                                                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                                                worker_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                                request_id  INTEGER NOT NULL REFERENCES job_requests(id) ON DELETE CASCADE,
                                                client_name TEXT NOT NULL,
                                                title       TEXT NOT NULL,
                                                work_type   TEXT NOT NULL,
                                                location    TEXT NOT NULL,
                                                created_at  TEXT DEFAULT (datetime('now'))
                                                    )`, (err) => {
                                                    if (err) { console.error('[DB] Error CREATE pending_requests:', err.message); return; }

                                                    // ── Verification system tables ──
                                                    db.run(`CREATE TABLE IF NOT EXISTS user_verification (
                                                        user_id             INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                                                        level               TEXT DEFAULT 'basic',
                                                        cedula              TEXT,
                                                        cedula_validated    INTEGER DEFAULT 0,
                                                        admin_verified      INTEGER DEFAULT 0,
                                                        verified_at         TEXT,
                                                        verified_by         INTEGER REFERENCES users(id)
                                                    )`);
                                                    // New level-based verification table (replaces user_verification)
                                                    db.run(`CREATE TABLE IF NOT EXISTS verification_levels (
                                                        user_id             INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                                                        level               INTEGER DEFAULT 0,
                                                        has_face_scan       INTEGER DEFAULT 0,
                                                        face_descriptor     TEXT,
                                                        has_cedula_front    INTEGER DEFAULT 0,
                                                        has_cedula_qr       INTEGER DEFAULT 0,
                                                        cedula_qr_data      TEXT,
                                                        has_record          INTEGER DEFAULT 0,
                                                        record_ocr_data     TEXT,
                                                        admin_verified      INTEGER DEFAULT 0,
                                                        updated_at          TEXT DEFAULT (datetime('now'))
                                                    )`);
                                                    db.run(`CREATE TABLE IF NOT EXISTS verification_documents (
                                                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                                                        user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                                        doc_type    TEXT NOT NULL,
                                                        file_path   TEXT NOT NULL,
                                                        status      TEXT DEFAULT 'pending',
                                                        notes       TEXT,
                                                        created_at  TEXT DEFAULT (datetime('now')),
                                                        reviewed_at TEXT,
                                                        reviewed_by INTEGER REFERENCES users(id)
                                                    )`);
                                                    db.run(`ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0`, (err) => { if (err && !err.message.includes('duplicate')) console.error('[DB] Error adding is_admin:', err.message); });
                                                    db.run(`ALTER TABLE users ADD COLUMN is_suspended INTEGER DEFAULT 0`, (err) => { if (err && !err.message.includes('duplicate')) console.error('[DB] Error adding is_suspended:', err.message); });
                                                    db.run(`ALTER TABLE users ADD COLUMN verification_requested INTEGER DEFAULT 0`, (err) => { if (err && !err.message.includes('duplicate')) console.error('[DB] Error adding verification_requested:', err.message); });
                                                    db.run(`ALTER TABLE users ADD COLUMN avatar_source TEXT DEFAULT NULL`, (err) => { if (err && !err.message.includes('duplicate')) console.error('[DB] Error adding avatar_source:', err.message); });
                                                    db.run(`ALTER TABLE worker_profiles ADD COLUMN verification_priority INTEGER DEFAULT 0`, (err) => { if (err && !err.message.includes('duplicate')) console.error('[DB] Error adding verification_priority:', err.message); });
                                                    db.run(`ALTER TABLE client_profiles ADD COLUMN verification_priority INTEGER DEFAULT 0`, (err) => { if (err && !err.message.includes('duplicate')) console.error('[DB] Error adding verification_priority:', err.message); });
                                                    // Ensure admin user has is_admin=1 (fixes existing DBs)
                                                    db.run(`UPDATE users SET is_admin = 1 WHERE email = ? AND is_admin = 0`, ['admin@boscasexpress.com']);

                                                    /* ── Datos de prueba (solo en base de datos nueva) ──────── */
                                                    if (!dbExists) {
                                                        console.log('[DB] Base de datos nueva — insertando datos de prueba...');
                                                        const hash = bcrypt.hashSync('1234', 10);
                                                        db.run(
                                                            `INSERT INTO users (email, password, name, role, is_verified, is_admin) VALUES (?, ?, ?, ?, ?, ?)`,
                                                            ['admin@boscasexpress.com', hash, 'Administrador', 'worker', 1, 1],
                                                            (err) => {
                                                                if (err) console.error('[DB] Error INSERT test user:', err.message);
                                                                else console.log('[DB] Usuario de prueba (admin): admin@boscasexpress.com / 1234');
                                                                if (callback) callback();
                                                            }
                                                        );
                                                    } else {
                                                        if (callback) callback();
                                                    }
                                            });
                                        });
                                    });
                                });
                            });
                        });
                    });
                });
            });
        });
    });
}

initDB();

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

        // Check if user is suspended
        db.get('SELECT is_suspended FROM users WHERE id = ?', [user.id], (err, row) => {
            if (err) return res.status(500).json({ message: 'Error al verificar usuario.' });
            if (row && row.is_suspended) {
                return res.status(403).json({ message: 'Tu cuenta ha sido suspendida. Contacta al administrador.' });
            }
            next();
        });
    });
}

function requireAdmin(req, res, next) {
    if (!req.user || !req.user.is_admin) {
        return res.status(403).json({ message: 'Acceso denegado. Solo administradores.' });
    }
    next();
}

function validateCedula(cedula) {
    if (!cedula) return false;
    const patterns = [
        /^(PE-|E-|N-|\d{1,2}-)\d+-\d+$/,
        /^(NIT-|RUC-)\d+-\d+$/
    ];
    return patterns.some(p => p.test(cedula.trim()));
}

/* ══════════
   RUTAS — AUTENTICACIÓN
   ══════════ */

/**
 * POST /api/register
 * Registra un nuevo usuario y envía código de verificación al correo.
 */
app.post('/api/register', rateLimit(3, 60000), async (req, res) => {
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
            db.get('SELECT id, email, name, role, status, is_admin, is_suspended FROM users WHERE email = ?', [email],
                (err, row) => { if (err) reject(err); else resolve(row); }
            );
        });

        if (user && user.is_suspended) {
            return res.status(403).json({ message: 'Tu cuenta ha sido suspendida.' });
        }

        // Enviar bienvenida
        sendWelcomeEmail(email, user.name).catch(console.error);

        const token = jwt.sign(
            { id: user.id, email: user.email, name: user.name, role: user.role, is_admin: user.is_admin },
            JWT_SECRET,
            { expiresIn: TOKEN_EXPIRY }
        );

        res.json({
            message: '¡Cuenta verificada! Bienvenido a BoscasExpress.',
            user: { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status, is_admin: user.is_admin },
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
app.post('/api/login', rateLimit(5, 60000), (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: 'Correo y contraseña son obligatorios.' });
    }

    db.get(
        'SELECT id, email, password, name, role, is_verified, status, is_admin, is_suspended FROM users WHERE email = ?',
        [email],
        (err, user) => {
            if (err) {
                console.error('[login] Error:', err.message);
                return res.status(500).json({ message: 'Error interno del servidor.' });
            }

            if (!user) {
                return res.status(401).json({ message: 'Correo o contraseña incorrectos.' });
            }

            if (user.is_suspended) {
                return res.status(403).json({ message: 'Tu cuenta ha sido suspendida. Contacta al administrador.' });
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

            const authUser = { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status, is_admin: user.is_admin };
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
                            'Solicitud pendiente',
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

/** GET /api/me/metrics — Métricas del usuario según rol */
app.get('/api/me/metrics', authenticateToken, (req, res) => {
    const userId = req.user.id;
    const userRole = req.user.role;

    // Obtener rol si no viene en el token
    db.get('SELECT role FROM users WHERE id = ?', [userId], (err, userRow) => {
        if (err || !userRow) return res.status(500).json({ message: 'Error al obtener usuario.' });

        const role = userRow.role || userRole;
        let queries = [];

        if (role === 'worker') {
            // Métricas para trabajador
            queries = [
                { key: 'requests_received', sql: "SELECT COUNT(*) as value FROM job_requests WHERE worker_id = ?", params: [userId] },
                { key: 'requests_completed', sql: "SELECT COUNT(*) as value FROM job_requests WHERE worker_id = ? AND status = 'completed'", params: [userId] },
                { key: 'avg_rating', sql: "SELECT ROUND(AVG(rating), 1) as value FROM reviews WHERE worker_id = ?", params: [userId] },
                { key: 'profile_views', sql: "SELECT COUNT(*) as value FROM notifications WHERE type = 'profile_view' AND data LIKE ?", params: [`%"worker_id":${userId}%`] }
            ];
        } else if (role === 'client') {
            // Métricas para cliente
            queries = [
                { key: 'active_requests', sql: "SELECT COUNT(*) as value FROM job_requests WHERE client_id = ? AND status IN ('available', 'in_progress')", params: [userId] },
                { key: 'completed_hires', sql: "SELECT COUNT(*) as value FROM job_requests WHERE client_id = ? AND status = 'completed'", params: [userId] },
                { key: 'reviews_given', sql: "SELECT COUNT(*) as value FROM reviews WHERE reviewer_id = ?", params: [userId] },
                { key: 'workers_hired', sql: "SELECT COUNT(DISTINCT worker_id) as value FROM job_requests WHERE client_id = ? AND status = 'completed'", params: [userId] }
            ];
        } else if (role === 'company') {
            // Métricas para empresa
            queries = [
                { key: 'listings_posted', sql: "SELECT COUNT(*) as value FROM listings WHERE user_id = ?", params: [userId] },
                { key: 'applications_received', sql: "SELECT COUNT(*) as value FROM job_requests jr JOIN listings l ON jr.listing_id = l.id WHERE l.user_id = ?", params: [userId] },
                { key: 'hired_count', sql: "SELECT COUNT(*) as value FROM job_requests jr JOIN listings l ON jr.listing_id = l.id WHERE l.user_id = ? AND jr.status = 'completed'", params: [userId] },
                { key: 'active_listings', sql: "SELECT COUNT(*) as value FROM listings l WHERE l.user_id = ? AND EXISTS (SELECT 1 FROM job_requests jr WHERE jr.listing_id = l.id AND jr.status = 'available')", params: [userId] }
            ];
        } else {
            return res.json({ role: role || 'none', metrics: [] });
        }

        const results = {};
        let completed = 0;

        queries.forEach(q => {
            db.get(q.sql, q.params, (err, row) => {
                if (err) {
                    results[q.key] = role === 'worker' && q.key === 'avg_rating' ? 'N/A' : 0;
                } else {
                    results[q.key] = row?.value || (q.key === 'avg_rating' ? 'N/A' : 0);
                }
                completed++;
                if (completed === queries.length) {
                    // Formatear métricas para el frontend
                    let metrics = [];
                    if (role === 'worker') {
                        metrics = [
                            { label: 'Solicitudes recibidas', value: results.requests_received, icon: '📥' },
                            { label: 'Trabajos completados', value: results.requests_completed, icon: '✅' },
                            { label: 'Calificación promedio', value: results.avg_rating, icon: '⭐' },
                            { label: 'Perfil visto', value: results.profile_views, icon: '👁️' }
                        ];
                    } else if (role === 'client') {
                        metrics = [
                            { label: 'Solicitudes activas', value: results.active_requests, icon: '📋' },
                            { label: 'Contrataciones', value: results.completed_hires, icon: '🤝' },
                            { label: 'Reseñas dadas', value: results.reviews_given, icon: '✍️' },
                            { label: 'Trabajadores contratados', value: results.workers_hired, icon: '👷' }
                        ];
                    } else if (role === 'company') {
                        metrics = [
                            { label: 'Ofertas publicadas', value: results.listings_posted, icon: '📢' },
                            { label: 'Aplicaciones recibidas', value: results.applications_received, icon: '📥' },
                            { label: 'Contrataciones', value: results.hired_count, icon: '🎯' },
                            { label: 'Ofertas activas', value: results.active_listings, icon: '🔥' }
                        ];
                    }
                    res.json({ role, metrics });
                }
            });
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

/** POST /api/me/avatar — Bloqueado: solo escaneo facial */
app.post('/api/me/avatar', authenticateToken, upload.single('avatar'), async (req, res) => {
    return res.status(403).json({ message: 'Esta área es solo para el escaneo de su rostro. Usa la opción "Escanear mi rostro" en la sección de verificación.' });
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

/* ═════════════════════════════════════════════════
   RUTAS — VERIFICACION DE IDENTIDAD
   ═════════════════════════════════════════════════ */

/** GET /api/verification/my-status — Nivel de verificacion del usuario */
app.get('/api/verification/my-status', authenticateToken, (req, res) => {
    db.get('SELECT * FROM user_verification WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al obtener estado.' });
        db.get('SELECT verification_requested FROM users WHERE id = ?', [req.user.id], (err, user) => {
            res.json({
                level: row?.level || 'basic',
                cedula: row?.cedula || null,
                cedula_validated: row?.cedula_validated || 0,
                admin_verified: row?.admin_verified || 0,
                verified_at: row?.verified_at || null,
                verification_requested: user?.verification_requested || 0
            });
        });
    });
});

/** POST /api/verification/upload-doc — Subir documento de verificacion */
app.post('/api/verification/upload-doc', authenticateToken, uploadVerification.single('document'), async (req, res) => {
    if (!req.file) return res.status(400).json({ message: 'No se recibio ningun archivo.' });

    const { doc_type } = req.body;
    const validTypes = ['cedula_front', 'cedula_back', 'diploma', 'record_policivo', 'ruc', 'comercial_license'];
    if (!validTypes.includes(doc_type)) {
        // Delete uploaded file if invalid type
        fs.unlink(req.file.path, () => {});
        return res.status(400).json({ message: 'Tipo de documento invalido.' });
    }

    const filePath = `/uploads/verification/${req.file.filename}`;

    db.run(
        `INSERT INTO verification_documents (user_id, doc_type, file_path, status)
         VALUES (?, ?, ?, 'pending')`,
        [req.user.id, doc_type, filePath],
        function(err) {
            if (err) return res.status(500).json({ message: 'Error al guardar documento.' });
            res.json({ id: this.lastID, message: 'Documento subido correctamente. Pendiente de revision.' });
        }
    );
});

/** GET /api/verification/my-docs — Listar documentos del usuario */
app.get('/api/verification/my-docs', authenticateToken, (req, res) => {
    db.all(
        'SELECT * FROM verification_documents WHERE user_id = ? ORDER BY created_at DESC',
        [req.user.id],
        (err, rows) => {
            if (err) return res.status(500).json({ message: 'Error al obtener documentos.' });
            res.json(rows || []);
        }
    );
});

/** DELETE /api/verification/my-docs/:id — Eliminar un documento (solo si pending) */
app.delete('/api/verification/my-docs/:id', authenticateToken, (req, res) => {
    db.get(
        'SELECT id, file_path FROM verification_documents WHERE id = ? AND user_id = ? AND status = ?',
        [req.params.id, req.user.id, 'pending'],
        (err, doc) => {
            if (err || !doc) return res.status(404).json({ message: 'Documento no encontrado o ya revisado.' });
            // Delete file
            const fullPath = path.join(__dirname, doc.file_path);
            if (fs.existsSync(fullPath)) fs.unlinkSync(fullPath);
            db.run('DELETE FROM verification_documents WHERE id = ?', [doc.id], (err) => {
                if (err) return res.status(500).json({ message: 'Error al eliminar.' });
                res.json({ message: 'Documento eliminado.' });
            });
        }
    );
});

/** POST /api/verification/request-review — Solicitar revision del admin */
app.post('/api/verification/request-review', authenticateToken, (req, res) => {
    const userId = req.user.id;

    // Check if user already has a pending request
    db.get('SELECT verification_requested FROM users WHERE id = ?', [userId], (err, user) => {
        if (err) return res.status(500).json({ message: 'Error.' });
        if (user && user.verification_requested) {
            return res.status(400).json({ message: 'Ya tienes una solicitud pendiente.' });
        }

        // Check user has uploaded at least one document with pending status
        db.get(
            'SELECT COUNT(*) as count FROM verification_documents WHERE user_id = ?',
            [userId],
            (err, row) => {
                if (err) return res.status(500).json({ message: 'Error.' });
                if (!row || row.count === 0) {
                    return res.status(400).json({ message: 'Debes subir al menos un documento antes de solicitar revision.' });
                }

                // Create or update user_verification entry
                const { cedula } = req.body;
                const cedulaValid = cedula ? validateCedula(cedula) : false;

                db.run(
                    `INSERT INTO user_verification (user_id, cedula, cedula_validated)
                     VALUES (?, ?, ?)
                     ON CONFLICT(user_id) DO UPDATE SET
                         cedula = excluded.cedula,
                         cedula_validated = excluded.cedula_validated`,
                    [userId, cedula || null, cedulaValid ? 1 : 0],
                    (err) => {
                        if (err) return res.status(500).json({ message: 'Error al guardar.' });

                        // Mark user as requested verification
                        db.run('UPDATE users SET verification_requested = 1 WHERE id = ?', [userId], (err) => {
                            if (err) return res.status(500).json({ message: 'Error.' });
                            res.json({ message: 'Solicitud de verificacion enviada. El administrador revisara tus documentos.' });
                        });
                    }
                );
            }
        );
    });
});

/* ═══════════════════════════════════════════════════
   RUTAS — VERIFICACION POR NIVELES (NUEVO SISTEMA)
   ═══════════════════════════════════════════════════ */

/**
 * POST /api/verify/face-scan
 * Guarda selfie como avatar, inicia nivel 1 de verificación
 */
app.post('/api/verify/face-scan', authenticateToken, async (req, res) => {
    const { image } = req.body; // base64 data URL
    if (!image) return res.status(400).json({ message: 'No se recibió la imagen.' });

    try {
        // Convertir base64 a buffer
        const matches = image.match(/^data:image\/(png|jpeg|jpg);base64,(.+)$/);
        if (!matches) return res.status(400).json({ message: 'Formato de imagen inválido.' });

        const ext = matches[1] === 'png' ? '.png' : '.jpg';
        const buffer = Buffer.from(matches[2], 'base64');
        const filename = `avatar-${req.user.id}-face-${Date.now()}${ext}`;
        const filePath = path.join(UPLOADS_DIR, filename);
        fs.writeFileSync(filePath, buffer);

        const avatarUrl = `/uploads/${filename}`;

        // Eliminar avatar anterior si existe
        db.get('SELECT avatar_url FROM users WHERE id = ?', [req.user.id], (err, row) => {
            if (row?.avatar_url) {
                const oldPath = path.join(__dirname, row.avatar_url);
                if (fs.existsSync(oldPath) && row.avatar_url !== avatarUrl) fs.unlinkSync(oldPath);
            }

            db.run('UPDATE users SET avatar_url = ?, avatar_source = ? WHERE id = ?',
                [avatarUrl, 'scan', req.user.id], function(err) {
                if (err) return res.status(500).json({ message: 'Error al guardar avatar.' });

                // Crear o actualizar verification_levels
                db.run(
                    `INSERT INTO verification_levels (user_id, level, has_face_scan, updated_at)
                     VALUES (?, 1, 1, datetime('now'))
                     ON CONFLICT(user_id) DO UPDATE SET
                         level = MAX(level, 1), has_face_scan = 1, updated_at = datetime('now')`,
                    [req.user.id],
                    (err2) => {
                        if (err2) console.error('[face-scan] Error updating level:', err2.message);
                        res.json({ message: 'Rostro escaneado correctamente.', avatar_url: avatarUrl, level: 1 });
                    }
                );
            });
        });
    } catch (err) {
        console.error('[face-scan] Error:', err);
        res.status(500).json({ message: 'Error al procesar el escaneo facial.' });
    }
});

/**
 * POST /api/verify/cedula-front
 * Recibe resultado del match facial entre selfie y cédula, avanza a nivel 2
 */
app.post('/api/verify/cedula-front', authenticateToken, (req, res) => {
    const { match } = req.body; // boolean: true/false

    db.get('SELECT level FROM verification_levels WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al verificar nivel.' });
        if (!row || row.level < 1) {
            return res.status(400).json({ message: 'Debes completar el escaneo facial primero.' });
        }
        if (!match) {
            return res.status(400).json({ message: 'El rostro de la cédula no coincide con tu selfie. Intenta con mejor iluminación.' });
        }

        db.run(
            `INSERT INTO verification_levels (user_id, level, has_face_scan, has_cedula_front, updated_at)
             VALUES (?, 2, 1, 1, datetime('now'))
             ON CONFLICT(user_id) DO UPDATE SET
                 level = MAX(level, 2), has_cedula_front = 1, updated_at = datetime('now')`,
            [req.user.id],
            (err2) => {
                if (err2) return res.status(500).json({ message: 'Error al actualizar nivel.' });
                res.json({ message: 'Cédula frontal verificada. Rostro coincide.', level: 2 });
            }
        );
    });
});

/**
 * POST /api/verify/cedula-back
 * Recibe datos del QR del reverso de la cédula, valida contra el perfil, avanza a nivel 3
 */
app.post('/api/verify/cedula-back', authenticateToken, (req, res) => {
    const { qrData } = req.body; // string: texto extraído del QR

    if (!qrData) return res.status(400).json({ message: 'No se recibieron datos del QR.' });

    db.get('SELECT level FROM verification_levels WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al verificar nivel.' });
        if (!row || row.level < 2) {
            return res.status(400).json({ message: 'Debes completar la verificación de cédula frontal primero.' });
        }

        // Intentar obtener datos del perfil del usuario
        db.get(`SELECT wp.full_name, wp.cedula FROM worker_profiles wp WHERE wp.user_id = ?
                UNION
                SELECT cp.full_name, NULL as cedula FROM client_profiles cp WHERE cp.user_id = ?`,
            [req.user.id, req.user.id], (err2, profile) => {
                if (err2 || !profile) {
                    return res.status(400).json({ message: 'Completa tu perfil antes de verificar la cédula.' });
                }

                // Extraer datos del QR (formato típico: "NOMBRE:xxx|CEDULA:xxx|FECHA_NAC:xxx")
                let qrName = '', qrCedula = '';
                const lines = qrData.split(/[\n\r|,]+/);
                for (const line of lines) {
                    const trimmed = line.trim();
                    if (trimmed.toLowerCase().startsWith('nombre') || trimmed.toLowerCase().startsWith('name')) {
                        qrName = trimmed.split(/[:=]/).slice(1).join(':').trim();
                    }
                    if (trimmed.toLowerCase().includes('cedula') || trimmed.toLowerCase().includes('cédula') || trimmed.toLowerCase().includes('id')) {
                        qrCedula = trimmed.split(/[:=]/).slice(1).join(':').trim();
                    }
                }

                // Si no se encuentra con formato estructurado, usar todo el texto como fallback
                if (!qrName && !qrCedula) {
                    // Buscar patrón de cédula en el texto completo
                    const cedulaMatch = qrData.match(/(PE-|E-|N-|\d{1,2}-)\d+-\d+/);
                    if (cedulaMatch) qrCedula = cedulaMatch[0];
                    qrName = qrData.replace(/\s+/g, ' ').trim().substring(0, 100);
                }

                let errors = [];
                let success = true;

                // Comparar nombre
                const profileName = (profile.full_name || '').toLowerCase().trim();
                const qrNameLower = qrName.toLowerCase().trim();
                if (profileName && qrNameLower) {
                    const nameMatch = profileName.includes(qrNameLower) || qrNameLower.includes(profileName);
                    if (!nameMatch) {
                        errors.push('El nombre del QR no coincide con tu perfil.');
                        success = false;
                    }
                }

                // Comparar cédula
                const profileCedula = (profile.cedula || '').replace(/[\s-]/g, '').toLowerCase();
                const qrCedulaClean = qrCedula.replace(/[\s-]/g, '').toLowerCase();
                if (profileCedula && qrCedulaClean && profileCedula !== qrCedulaClean) {
                    errors.push('El número de cédula del QR no coincide con tu perfil.');
                    success = false;
                }

                if (!success) {
                    return res.status(400).json({ message: errors.join(' '), qr_extracted: { name: qrName, cedula: qrCedula } });
                }

                // Guardar datos del QR y avanzar nivel
                db.run(
                    `INSERT INTO verification_levels (user_id, level, has_face_scan, has_cedula_front, has_cedula_qr, cedula_qr_data, updated_at)
                     VALUES (?, 3, 1, 1, 1, ?, datetime('now'))
                     ON CONFLICT(user_id) DO UPDATE SET
                         level = MAX(level, 3), has_cedula_qr = 1, cedula_qr_data = ?, updated_at = datetime('now')`,
                    [req.user.id, qrData, qrData],
                    (err3) => {
                        if (err3) return res.status(500).json({ message: 'Error al actualizar nivel.' });
                        res.json({ message: 'QR verificado. Datos coinciden con tu perfil.', level: 3 });
                    }
                );
            }
        );
    });
});

/**
 * POST /api/verify/record
 * Recibe OCR del récord policivo, valida contra QR data, avanza a nivel 4
 */
app.post('/api/verify/record', authenticateToken, (req, res) => {
    const { ocrText } = req.body; // string: texto extraído del récord policivo

    if (!ocrText) return res.status(400).json({ message: 'No se recibió el texto del récord.' });

    db.get('SELECT level, cedula_qr_data FROM verification_levels WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al verificar nivel.' });
        if (!row || row.level < 3) {
            return res.status(400).json({ message: 'Debes completar la verificación del QR primero.' });
        }

        const qrData = row.cedula_qr_data || '';
        const ocrLower = ocrText.toLowerCase();

        // Extraer datos del QR para comparar
        let qrCedula = '', qrName = '';
        const qrLines = qrData.split(/[\n\r|,]+/);
        for (const line of qrLines) {
            const t = line.trim();
            if (t.toLowerCase().startsWith('nombre') || t.toLowerCase().startsWith('name')) {
                qrName = t.split(/[:=]/).slice(1).join(':').trim().toLowerCase();
            }
            if (t.toLowerCase().includes('cedula') || t.toLowerCase().includes('cédula') || t.toLowerCase().includes('id')) {
                qrCedula = t.split(/[:=]/).slice(1).join(':').trim().toLowerCase();
            }
        }

        // Fallback: buscar cédula en QR con regex
        if (!qrCedula) {
            const m = qrData.match(/(PE-|E-|N-|\d{1,2}-)\d+-\d+/);
            if (m) qrCedula = m[0].toLowerCase();
        }

        // Obtener nombre del perfil
        db.get(`SELECT full_name, cedula FROM worker_profiles WHERE user_id = ?
                UNION
                SELECT full_name, cedula FROM client_profiles WHERE user_id = ?`,
            [req.user.id, req.user.id], (err2, profile) => {
                if (err2) return res.status(500).json({ message: 'Error al obtener perfil.' });

                const profileCedula = (profile?.cedula || qrCedula).replace(/[\s-]/g, '').toLowerCase();
                const profileName = (profile?.full_name || qrName).toLowerCase();

                // Verificar que la cédula aparece en el récord
                let cedulaMatch = profileCedula ? ocrLower.includes(profileCedula) : false;

                // O fallback: buscar patrón de cédula en el OCR
                if (!cedulaMatch) {
                    const ocrCedula = ocrText.match(/(PE-|E-|N-|\d{1,2}-)\d+-\d+/);
                    if (ocrCedula && profileCedula) {
                        cedulaMatch = ocrCedula[0].replace(/[\s-]/g, '').toLowerCase() === profileCedula;
                    }
                }

                // Verificar que el nombre (al menos primer nombre o apellido) aparece
                const nameParts = profileName.split(/\s+/).filter(p => p.length > 3);
                let nameMatch = false;
                for (const part of nameParts) {
                    if (ocrLower.includes(part)) { nameMatch = true; break; }
                }

                if (!cedulaMatch && !nameMatch) {
                    return res.status(400).json({ message: 'El récord policivo no parece corresponder a este usuario. No se encontraron coincidencias de nombre o cédula.' });
                }

                if (!cedulaMatch) {
                    return res.status(400).json({ message: 'El récord policivo no contiene el número de cédula del usuario. Asegúrate de que sea tu récord.' });
                }

                // Avanzar a nivel 4
                db.run(
                    `INSERT INTO verification_levels (user_id, level, has_face_scan, has_cedula_front, has_cedula_qr, has_record, record_ocr_data, updated_at)
                     VALUES (?, 4, 1, 1, 1, 1, ?, datetime('now'))
                     ON CONFLICT(user_id) DO UPDATE SET
                         level = MAX(level, 4), has_record = 1, record_ocr_data = ?, updated_at = datetime('now')`,
                    [req.user.id, ocrText, ocrText],
                    (err3) => {
                        if (err3) return res.status(500).json({ message: 'Error al actualizar nivel.' });
                        res.json({ message: 'Récord policivo verificado. Nivel 4 alcanzado.', level: 4 });
                    }
                );
            }
        );
    });
});

/**
 * GET /api/verify/level — Obtener nivel de verificación actual del usuario
 */
app.get('/api/verify/level', authenticateToken, (req, res) => {
    db.get('SELECT * FROM verification_levels WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al obtener nivel.' });
        if (!row) {
            return res.json({ level: 0, has_face_scan: 0, has_cedula_front: 0, has_cedula_qr: 0, has_record: 0, admin_verified: 0 });
        }
        res.json(row);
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
               COUNT(r.id) AS review_count,
               COALESCE(vl.level, 0) AS verification_level,
               COALESCE(uv.level, 'basic') AS old_verification_level
        FROM users u
        JOIN worker_profiles wp ON wp.user_id = u.id
        LEFT JOIN reviews r ON r.worker_id = u.id
        LEFT JOIN verification_levels vl ON vl.user_id = u.id
        LEFT JOIN user_verification uv ON uv.user_id = u.id
        WHERE u.role = 'worker' AND u.is_verified = 1
    `;
    const params = [];

    if (work_type) { query += ' AND wp.work_type LIKE ?'; params.push(`%${work_type}%`); }
    if (location)  { query += ' AND wp.location  LIKE ?'; params.push(`%${location}%`);  }

    query += ' GROUP BY u.id ORDER BY vl.level DESC, avg_rating DESC';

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
                COUNT(r.id) AS review_count,
                COALESCE(vl.level, 0) AS verification_level
         FROM users u
         JOIN worker_profiles wp ON wp.user_id = u.id
         LEFT JOIN reviews r ON r.worker_id = u.id
         LEFT JOIN verification_levels vl ON vl.user_id = u.id
         WHERE u.role = 'worker' AND u.is_verified = 1 AND u.status = 'available'
         GROUP BY u.id
         ORDER BY vl.level DESC, avg_rating DESC`,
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
               COUNT(r.id) AS review_count,
               COALESCE(vl.level, 0) AS verification_level
        FROM users u
        JOIN worker_profiles wp ON wp.user_id = u.id
        LEFT JOIN reviews r ON r.worker_id = u.id
        LEFT JOIN verification_levels vl ON vl.user_id = u.id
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

    // Verificar identidad
    db.get('SELECT level FROM user_verification WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al verificar identidad.' });
        if (!row || row.level === 'basic') {
            return res.status(403).json({ message: 'No puedes hacer una publicación hasta que completes la verificación de identidad.' });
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

    db.get(
        `SELECT * FROM job_requests
         WHERE id = ?
           AND status = ?
           AND (worker_id = ? OR worker_id IS NULL)`,
        [req.params.id, 'available', req.user.id],
        (err, request) => {
        if (err) return res.status(500).json({ message: 'Error al buscar la solicitud.' });
        if (!request) return res.status(404).json({ message: 'Solicitud no encontrada o ya procesada.' });

        db.run(
            `UPDATE job_requests
             SET status = 'in_progress', worker_id = ?, updated_at = datetime('now')
             WHERE id = ?`,
            [req.user.id, req.params.id],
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

    db.get('SELECT * FROM job_requests WHERE id = ? AND worker_id = ? AND status IN (?, ?)',
        [req.params.id, req.user.id, 'available', 'in_progress'], (err, request) => {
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
                wp.work_type, wp.full_name AS worker_full_name,
                (SELECT id FROM reviews WHERE reviewer_id = ? AND worker_id = jr.worker_id AND job_request_id = jr.id) AS review_id
         FROM job_requests jr
         JOIN users u ON u.id = jr.worker_id
         LEFT JOIN worker_profiles wp ON wp.user_id = jr.worker_id
         WHERE jr.client_id = ? AND jr.status = 'completed'
         ORDER BY jr.updated_at DESC`,
        [req.user.id, req.user.id],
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
    const { temp_token, code } = req.body || {};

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
            db.get('SELECT id, email, name, role, status, is_verified, avatar_url, is_admin, is_suspended FROM users WHERE email = ?',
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
            user = { id: result.lastID, email, name, role: null, status: 'available', avatar_url: picture || null, is_admin: 0, is_suspended: 0 };
            sendWelcomeEmail(email, name).catch(console.error);
        } else {
            if (existing.is_suspended) {
                return res.status(403).json({ message: 'Tu cuenta ha sido suspendida.' });
            }
            // Actualizar avatar si es necesario
            if (!existing.avatar_url && picture) {
                await new Promise((resolve, reject) => {
                    db.run('UPDATE users SET avatar_url = ? WHERE id = ?', [picture, existing.id],
                        (err) => { if (err) reject(err); else resolve(); }
                    );
                });
                existing.avatar_url = picture;
            }
            user = existing;
        }

        // 5. Generar JWT real y devolver
        const token = jwt.sign(user, JWT_SECRET, { expiresIn: TOKEN_EXPIRY });
        res.json({ user, token, message: '¡Bienvenido!' });

    } catch (error) {
        console.error('[google-verify] Error:', error);

        if (error.name === 'JsonWebTokenError' || error.name === 'TokenExpiredError') {
            return res.status(400).json({ message: 'Token inválido o expirado. Solicita un nuevo código.' });
        }

        res.status(500).json({ message: 'Ocurrió un error interno al verificar tu cuenta con Google.' });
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
    RUTAS — PUBLICACIONES LABORALES
    ══════ */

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

    db.get('SELECT level FROM user_verification WHERE user_id = ?', [req.user.id], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error al verificar identidad.' });
        if (!row || row.level === 'basic') {
            return res.status(403).json({ message: 'No puedes hacer una publicación hasta que completes la verificación de identidad.' });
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
         WHERE jr.status = 'available' AND (u.role IS NULL OR u.role = 'client') AND jr.worker_id IS NULL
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

/** GET /api/requests/:id — Obtener detalles de una solicitud */
app.get('/api/requests/:id', authenticateToken, (req, res) => {
    db.get(`SELECT jr.*, u.name AS client_name
           FROM job_requests jr
           LEFT JOIN users u ON u.id = jr.client_id
           WHERE jr.id = ?`,
        [req.params.id], (err, request) => {
            if (err) return res.status(500).json({ message: 'Error al buscar la solicitud.' });
            if (!request) return res.status(404).json({ message: 'Solicitud no encontrada.' });
            res.json(request);
        }
    );
});

/* ════════════════════════════════════════════════════════════
   API — ACTIVIDAD RECIENTE (index.html)
   ════════════════════════════════════════════════════════════ */

/** GET /api/recent-activity — Últimas solicitudes, trabajadores y ofertas */
app.get('/api/recent-activity', (req, res) => {
    const limit = 9;

    // 1. Solicitudes recientes (clientes y empresas)
    db.all(
        `SELECT
            'request' AS type,
            'Solicitud' AS label,
            jr.title,
            jr.description,
            jr.work_type,
            jr.location,
            u.name AS author_name,
            jr.created_at
         FROM job_requests jr
         JOIN users u ON u.id = jr.client_id
         WHERE jr.status = 'available' AND (u.role IS NULL OR u.role = 'client')
         ORDER BY jr.created_at DESC
         LIMIT ?`,
        [limit],
        (err, requests) => {
            if (err) return res.status(500).json({ message: 'Error al obtener actividad.' });

            // 2. Trabajadores recientes verificados
            db.all(
                `SELECT
                    'worker' AS type,
                    'Trabajador' AS label,
                    p.full_name AS title,
                    p.bio AS description,
                    p.work_type,
                    p.location,
                    u.name AS author_name,
                    u.created_at,
                     COALESCE(vl.level, 0) AS verification_level
                 FROM users u
                 JOIN worker_profiles p ON p.user_id = u.id
                 LEFT JOIN verification_levels vl ON vl.user_id = u.id
                 WHERE u.is_verified = 1 AND u.role = 'worker'
                 ORDER BY u.created_at DESC
                 LIMIT ?`,
                [limit],
                (err2, workers) => {
                    if (err2) return res.status(500).json({ message: 'Error al obtener actividad.' });

                    // 3. Ofertas de empresas recientes
                    db.all(
                        `SELECT
                            'listing' AS type,
                            'Oferta' AS label,
                            jr.title,
                            jr.description,
                            jr.work_type,
                            jr.location,
                            u.name AS author_name,
                            jr.created_at
                         FROM job_requests jr
                         JOIN users u ON u.id = jr.client_id
                         WHERE jr.status = 'available' AND u.role = 'company'
                         ORDER BY jr.created_at DESC
                         LIMIT ?`,
                        [limit],
                        (err3, listings) => {
                            if (err3) return res.status(500).json({ message: 'Error al obtener actividad.' });

                            // Combinar y ordenar por fecha
                            const all = [...(requests || []), ...(workers || []), ...(listings || [])];
                            all.sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

                            // Devolver solo los primeros 'limit' elementos
                            res.json(all.slice(0, limit));
                        }
                    );
                }
            );
        }
    );
});

/* ═════════════════════════════════════════════════
   RUTAS — ADMINISTRADOR
   ═════════════════════════════════════════════════ */

/** GET /api/admin/verification-requests — Solicitudes pendientes */
app.get('/api/admin/verification-requests', authenticateToken, requireAdmin, (req, res) => {
    const { status } = req.query;
    let query = `
        SELECT u.id AS user_id, u.name, u.email, u.role, u.verification_requested,
               uv.level, uv.cedula, uv.cedula_validated, uv.admin_verified
        FROM users u
        LEFT JOIN user_verification uv ON uv.user_id = u.id
        WHERE u.verification_requested = 1
    `;
    if (status === 'approved') {
        query = `
            SELECT u.id AS user_id, u.name, u.email, u.role, u.verification_requested,
                   uv.level, uv.cedula, uv.cedula_validated, uv.admin_verified
            FROM users u
            JOIN user_verification uv ON uv.user_id = u.id
            WHERE uv.admin_verified = 1
        `;
    } else if (status === 'rejected') {
        query = `
            SELECT u.id AS user_id, u.name, u.email, u.role, u.verification_requested,
                   uv.level, uv.cedula, uv.cedula_validated, uv.admin_verified
            FROM users u
            JOIN verification_documents vd ON vd.user_id = u.id
            WHERE vd.status = 'rejected'
            GROUP BY u.id
        `;
    }
    query += ' ORDER BY u.name ASC';

    db.all(query, [], (err, rows) => {
        if (err) return res.status(500).json({ message: 'Error.' });
        res.json(rows || []);
    });
});

/** GET /api/admin/verification-requests/:id — Detalle de solicitud + docs */
app.get('/api/admin/verification-requests/:id', authenticateToken, requireAdmin, (req, res) => {
    const userId = req.params.id;

    db.get('SELECT id, name, email, role, created_at FROM users WHERE id = ?', [userId], (err, user) => {
        if (err || !user) return res.status(404).json({ message: 'Usuario no encontrado.' });

        db.get('SELECT * FROM user_verification WHERE user_id = ?', [userId], (err, verification) => {
            db.all('SELECT * FROM verification_documents WHERE user_id = ? ORDER BY created_at DESC', [userId], (err, docs) => {
                // Get profile based on role
                let profileQuery = '';
                if (user.role === 'worker') profileQuery = 'SELECT * FROM worker_profiles WHERE user_id = ?';
                else if (user.role === 'client') profileQuery = 'SELECT * FROM client_profiles WHERE user_id = ?';
                else if (user.role === 'company') profileQuery = 'SELECT * FROM company_profiles WHERE user_id = ?';

                if (profileQuery) {
                    db.get(profileQuery, [userId], (err, profile) => {
                        res.json({ user, verification: verification || null, documents: docs || [], profile: profile || null });
                    });
                } else {
                    res.json({ user, verification: verification || null, documents: docs || [], profile: null });
                }
            });
        });
    });
});

/** POST /api/admin/verification-requests/:id/approve — Aprobar verificacion */
app.post('/api/admin/verification-requests/:id/approve', authenticateToken, requireAdmin, (req, res) => {
    const userId = req.params.id;
    const { notes } = req.body;

    // Mark all pending docs as approved
    db.run(
        `UPDATE verification_documents SET status = 'approved', notes = ?, reviewed_at = datetime('now'), reviewed_by = ?
         WHERE user_id = ? AND status = 'pending'`,
        [notes || null, req.user.id, userId],
        function(err) {
            if (err) return res.status(500).json({ message: 'Error al actualizar documentos.' });

            // Update user_verification
            db.run(
                `INSERT INTO user_verification (user_id, level, admin_verified, verified_at, verified_by)
                 VALUES (?, 'verified', 1, datetime('now'), ?)
                 ON CONFLICT(user_id) DO UPDATE SET
                     level = 'verified', admin_verified = 1,
                     verified_at = datetime('now'), verified_by = ?`,
                [userId, req.user.id, req.user.id],
                function(err) {
                    if (err) return res.status(500).json({ message: 'Error al aprobar.' });

                    // Reset verification_requested flag
                    db.run('UPDATE users SET verification_requested = 0 WHERE id = ?', [userId]);

                    // Notify user
                    db.get('SELECT name, email FROM users WHERE id = ?', [userId], (err, user) => {
                        if (user) {
                            notifyUser(userId, 'verification_approved', 'Verificacion aprobada',
                                'Felicidades! Tu cuenta ha sido verificada. Ya tienes la insignia de verificacion en tu perfil.'
                            ).catch(() => {});
                            sendVerificationApprovedEmail(user.email, user.name).catch(console.error);
                        }
                    });

                    res.json({ message: 'Usuario verificado correctamente.' });
                }
            );
        }
    );
});

/** POST /api/admin/verification-requests/:id/reject — Rechazar verificacion */
app.post('/api/admin/verification-requests/:id/reject', authenticateToken, requireAdmin, (req, res) => {
    const userId = req.params.id;
    const { reason } = req.body;

    if (!reason) return res.status(400).json({ message: 'Debes proporcionar un motivo de rechazo.' });

    // Mark all pending docs as rejected
    db.run(
        `UPDATE verification_documents SET status = 'rejected', notes = ?, reviewed_at = datetime('now'), reviewed_by = ?
         WHERE user_id = ? AND status = 'pending'`,
        [reason, req.user.id, userId],
        function(err) {
            if (err) return res.status(500).json({ message: 'Error al actualizar documentos.' });

            // Reset verification_requested so they can re-apply
            db.run('UPDATE users SET verification_requested = 0 WHERE id = ?', [userId]);

            // Notify user
            db.get('SELECT name, email FROM users WHERE id = ?', [userId], (err, user) => {
                if (user) {
                    notifyUser(userId, 'verification_rejected', 'Verificacion rechazada',
                        `Tu solicitud de verificacion fue rechazada. Motivo: ${reason}`
                    ).catch(() => {});
                    sendVerificationRejectedEmail(user.email, user.name, reason).catch(console.error);
                }
            });

            res.json({ message: 'Solicitud rechazada. Se notifico al usuario.' });
        }
    );
});

/** GET /api/admin/users — Listar usuarios (con filtros) */
app.get('/api/admin/users', authenticateToken, requireAdmin, (req, res) => {
    const { search, role } = req.query;
    let query = 'SELECT id, email, name, role, status, is_verified, is_admin, is_suspended, verification_requested, created_at FROM users WHERE 1=1';
    const params = [];

    if (search) { query += ' AND (name LIKE ? OR email LIKE ?)'; params.push(`%${search}%`, `%${search}%`); }
    if (role) { query += ' AND role = ?'; params.push(role); }

    query += ' ORDER BY created_at DESC LIMIT 100';

    db.all(query, params, (err, rows) => {
        if (err) return res.status(500).json({ message: 'Error.' });
        res.json(rows || []);
    });
});

/** GET /api/admin/users/:id — Detalle de usuario */
app.get('/api/admin/users/:id', authenticateToken, requireAdmin, (req, res) => {
    const userId = req.params.id;
    db.get('SELECT id, email, name, role, status, is_verified, is_admin, is_suspended, verification_requested, avatar_url, created_at FROM users WHERE id = ?', [userId], (err, user) => {
        if (err || !user) return res.status(404).json({ message: 'Usuario no encontrado.' });
        res.json(user);
    });
});

/** POST /api/admin/users/:id/suspend — Suspender usuario */
app.post('/api/admin/users/:id/suspend', authenticateToken, requireAdmin, (req, res) => {
    const userId = req.params.id;
    if (userId == req.user.id) return res.status(400).json({ message: 'No puedes suspenderte a ti mismo.' });

    db.run('UPDATE users SET is_suspended = 1 WHERE id = ?', [userId], function(err) {
        if (err) return res.status(500).json({ message: 'Error.' });
        notifyUser(userId, 'account_suspended', 'Cuenta suspendida',
            'Tu cuenta ha sido suspendida. Contacta al administrador para mas informacion.'
        ).catch(() => {});
        res.json({ message: 'Usuario suspendido.' });
    });
});

/** POST /api/admin/users/:id/unsuspend — Reactivar usuario */
app.post('/api/admin/users/:id/unsuspend', authenticateToken, requireAdmin, (req, res) => {
    db.run('UPDATE users SET is_suspended = 0 WHERE id = ?', [req.params.id], function(err) {
        if (err) return res.status(500).json({ message: 'Error.' });
        notifyUser(req.params.id, 'account_unsuspended', 'Cuenta reactivada',
            'Tu cuenta ha sido reactivada. Ya puedes iniciar sesion nuevamente.'
        ).catch(() => {});
        res.json({ message: 'Usuario reactivado.' });
    });
});

/** GET /api/admin/stats — Estadisticas del admin */
app.get('/api/admin/stats', authenticateToken, requireAdmin, (req, res) => {
    let stats = {};

    db.get('SELECT COUNT(*) as total FROM users', [], (err, row) => {
        stats.total_users = row?.total || 0;
        db.get("SELECT COUNT(*) as total FROM users WHERE role = 'worker'", [], (err, row) => {
            stats.total_workers = row?.total || 0;
            db.get("SELECT COUNT(*) as total FROM users WHERE role = 'client'", [], (err, row) => {
                stats.total_clients = row?.total || 0;
                db.get("SELECT COUNT(*) as total FROM users WHERE role = 'company'", [], (err, row) => {
                    stats.total_companies = row?.total || 0;
                    db.get('SELECT COUNT(*) as total FROM users WHERE is_suspended = 1', [], (err, row) => {
                        stats.suspended_users = row?.total || 0;
                        db.get('SELECT COUNT(*) as total FROM verification_documents WHERE status = ?', ['pending'], (err, row) => {
                            stats.pending_verifications = row?.total || 0;
                            db.get("SELECT COUNT(*) as total FROM verification_levels WHERE level >= 4", [], (err, row) => {
                                stats.verified_users = row?.total || 0;
                                db.get("SELECT COUNT(*) as total FROM job_requests WHERE status = 'available'", [], (err, row) => {
                                    stats.active_requests = row?.total || 0;
                                    res.json(stats);
                                });
                            });
                        });
                    });
                });
            });
        });
    });
});

/* RUTA 404 — debe ir al final */
app.use((req, res) => {
    if (req.path.startsWith('/api/')) {
        return res.status(404).json({ message: 'Ruta no encontrada.' });
    }
    res.status(404).sendFile(path.join(__dirname, '404.html'));
});

/* ARRANQUE */
httpServer.on('error', (error) => {
    if (error.code === 'EADDRINUSE') {
        console.error(`\n[server] No se puede iniciar porque el puerto ${PORT} ya esta en uso.`);
        console.error(`[server] Cierra la otra instancia o cambia PORT en tu archivo .env.\n`);
        return;
    }

    console.error('\n[server] Error al iniciar el servidor:', error);
});

httpServer.listen(PORT, () => {
    console.log(`\n[server] Servidor iniciado`);
    console.log(`[server]    Landing: http://localhost:${PORT}/`);
    console.log(`[server]    App: http://localhost:${PORT}/app.html`);
    console.log(`[server]    Puerto: ${PORT}\n`);
});
