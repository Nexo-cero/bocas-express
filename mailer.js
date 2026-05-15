/**
 * mailer.js
 * ─────────────────────────────────────────────────────────────
 * Configuración de Nodemailer con Gmail y funciones de envío.
 *
 * Exporta:
 *  - sendVerificationEmail(email, code)  → correo de verificación
 *  - sendWelcomeEmail(email, name)       → bienvenida tras verificar
 * ─────────────────────────────────────────────────────────────
 */

require('dotenv').config();
const nodemailer = require('nodemailer');

/* ── Transporter (conexión con Gmail) ───────────────────────── */
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS   // Contraseña de aplicación, NO la normal
    }
});

/* ── Verificar conexión al iniciar ──────────────────────────── */
transporter.verify((error) => {
    if (error) {
        console.error('[mailer] ❌ No se pudo conectar al servidor de correo:', error.message);
        console.error('[mailer]    Revisa EMAIL_USER y EMAIL_PASS en tu archivo .env');
    } else {
        console.log('[mailer] ✅ Servidor de correo listo para enviar mensajes.');
    }
});

/* ── Plantilla base de correo (HTML) ────────────────────────── */
function baseTemplate(contenido) {
    return `
    <!DOCTYPE html>
    <html lang="es">
    <head>
      <meta charset="UTF-8">
      <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #f6f8fb; margin: 0; padding: 0; }
        .wrapper { max-width: 520px; margin: 40px auto; background: #ffffff;
                   border-radius: 16px; overflow: hidden;
                   box-shadow: 0 8px 32px rgba(15,23,42,0.10); }
        .header { background: linear-gradient(135deg, #0f172a, #2563eb);
                  padding: 32px 40px; text-align: center; }
        .header h1 { color: #ffffff; margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }
        .header p  { color: #bfdbfe; margin: 6px 0 0; font-size: 0.9rem; }
        .body   { padding: 36px 40px; color: #1f2937; line-height: 1.7; }
        .code-box { background: #eff6ff; border: 2px dashed #93c5fd;
                    border-radius: 12px; text-align: center;
                    padding: 24px; margin: 24px 0; }
        .code-box span { font-size: 2.4rem; font-weight: 800;
                         letter-spacing: 0.3em; color: #1d4ed8; }
        .note { font-size: 0.85rem; color: #64748b; margin-top: 20px; }
        .footer { background: #f1f5f9; padding: 18px 40px;
                  text-align: center; font-size: 0.8rem; color: #94a3b8; }
      </style>
    </head>
    <body>
      <div class="wrapper">
        <div class="header">
          <h1>BoscasExpress</h1>
          <p>Plataforma de empleo · Bocas del Toro, Panamá</p>
        </div>
        <div class="body">${contenido}</div>
        <div class="footer">© 2026 BoscasExpress · Bocas del Toro, Panamá</div>
      </div>
    </body>
    </html>`;
}

/* ── Enviar código de verificación ──────────────────────────── */

/**
 * Envía un correo con el código de 6 dígitos para verificar la cuenta.
 * @param {string} email - Correo destino
 * @param {string} code  - Código de 6 dígitos generado en el servidor
 * @returns {Promise<void>}
 */
async function sendVerificationEmail(email, code) {
    const html = baseTemplate(`
        <p>Hola 👋</p>
        <p>Gracias por registrarte en <strong>BoscasExpress</strong>. Para confirmar
        que este correo te pertenece, ingresa el siguiente código en la página:</p>
        <div class="code-box">
            <span>${code}</span>
        </div>
        <p>Este código es válido por <strong>15 minutos</strong>.
        Si no solicitaste esta cuenta, puedes ignorar este mensaje.</p>
        <p class="note">Por seguridad, nunca compartas este código con nadie.</p>
    `);

    await transporter.sendMail({
        from:    process.env.EMAIL_FROM,
        to:      email,
        subject: `${code} es tu código de verificación — BoscasExpress`,
        html
    });

    console.log(`[mailer] Código de verificación enviado a ${email}`);
}

/* ── Enviar bienvenida tras verificar ───────────────────────── */

/**
 * Envía un correo de bienvenida una vez que el usuario verificó su cuenta.
 * @param {string} email - Correo destino
 * @param {string} name  - Nombre del usuario
 */
async function sendWelcomeEmail(email, name) {
    const html = baseTemplate(`
        <p>¡Hola, <strong>${name}</strong>! 🎉</p>
        <p>Tu cuenta en <strong>BoscasExpress</strong> ha sido verificada exitosamente.
        Ya puedes crear tu perfil y empezar a conectarte con oportunidades laborales
        en Bocas del Toro.</p>
        <p>Accede a la plataforma desde el botón de tu correo o directamente en
        <a href="https://boscasexpress.com" style="color:#2563eb;">boscasexpress.com</a>.</p>
        <p>¡Mucho éxito! 🚀</p>
    `);

    await transporter.sendMail({
        from:    process.env.EMAIL_FROM,
        to:      email,
        subject: '¡Bienvenido a BoscasExpress!',
        html
    });

    console.log(`[mailer] Correo de bienvenida enviado a ${email}`);
}

/* ── Notificar aprobacion de verificacion ──────────── */

async function sendVerificationApprovedEmail(email, name) {
    const html = baseTemplate(`
        <p>Hola, <strong>${name}</strong>!</p>
        <p>Tu cuenta en <strong>BoscasExpress</strong> ha sido <strong style="color:#059669;">verificada exitosamente</strong>.</p>
        <p>Ya tienes la insignia de verificacion en tu perfil, lo que aumenta la confianza de clientes y empresas al contactarte.</p>
        <p>Accede a tu perfil para ver tu nueva insignia: <a href="https://boscasexpress.com/profile.html" style="color:#2563eb;">boscasexpress.com/perfil</a></p>
        <p>Gracias por formar parte de nuestra comunidad.</p>
    `);

    await transporter.sendMail({
        from:    process.env.EMAIL_FROM,
        to:      email,
        subject: 'Verificacion aprobada — BoscasExpress',
        html
    });

    console.log(`[mailer] Correo de verificacion aprobada enviado a ${email}`);
}

/* ── Notificar rechazo de verificacion ─────────────── */

async function sendVerificationRejectedEmail(email, name, reason) {
    const html = baseTemplate(`
        <p>Hola, <strong>${name}</strong>.</p>
        <p>Tu solicitud de verificacion en <strong>BoscasExpress</strong> no pudo ser aprobada por el siguiente motivo:</p>
        <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:16px;margin:16px 0;color:#dc2626;">
            ${reason}
        </div>
        <p>Puedes subir nuevamente tus documentos desde tu perfil y solicitar una nueva revision.</p>
        <p>Si tienes dudas, respondenos a este correo.</p>
    `);

    await transporter.sendMail({
        from:    process.env.EMAIL_FROM,
        to:      email,
        subject: 'Verificacion no aprobada — BoscasExpress',
        html
    });

    console.log(`[mailer] Correo de verificacion rechazada enviado a ${email}`);
}

module.exports = { sendVerificationEmail, sendWelcomeEmail, sendVerificationApprovedEmail, sendVerificationRejectedEmail };
