# PRD — BoscasExpress v2.0
## Plataforma de Empleo para Bocas del Toro, Panamá

---

## 1. Resumen Ejecutivo

**BoscasExpress** es una plataforma web monolítica que conecta empleadores locales con jóvenes talentos (especialmente recién graduados) en Bocas del Toro, Panamá. Facilita la creación de perfiles de trabajadores, la publicación de solicitudes de trabajo, y el sistema de reseñas para generar confianza entre las partes.

- **Versión**: 2.0.0
- **Tipo**: SPA (Single Page Application) con hash-based routing
- **Stack**: Node.js + Express + SQLite + Socket.IO
- **Público objetivo**: Recién graduados, trabajadores independientes, clientes y empresas en Bocas del Toro

---

## 2. Objetivos del Producto

| Objetivo | Descripción |
|---|---|
| **Conectar talento con empleo** | Facilitar que jóvenes recién graduados encuentren su primer empleo en la región |
| **Directorio de trabajadores** | Crear un directorio público y filtrable de trabajadores verificados por tipo de trabajo y ubicación |
| **Gestión de solicitudes** | Permitir a clientes publicar solicitudes de trabajo y a trabajadores aceptarlas |
| **Sistema de confianza** | Implementar reseñas con rating 1-5 para generar reputación de trabajadores |
| **Notificaciones en tiempo real** | Alertar a trabajadores y clientes sobre nuevas solicitudes, aceptaciones y completaciones |

---

## 3. Usuarios y Roles

### 3.1 Tipos de Usuario

| Rol | Descripción | Permisos |
|---|---|---|
| **Worker (Trabajador)** | Profesional o técnico que ofrece servicios | Crear perfil worker, cambiar estado (available/busy/unavailable), aceptar/rechazar solicitudes, ver reseñas propias |
| **Client (Solicitante)** | Persona que busca contratar un servicio | Crear perfil client, publicar solicitudes, dejar reseñas |
| **Company (Empresa)** | Empresa que busca contratar trabajadores o publicar empleos | Crear perfil company, publicar solicitudes, gestionar publicaciones laborales |

### 3.2 Flujo de Registro

```
Registro → Código de verificación (email, 6 dígitos, 15 min) → Selección de rol → Perfil → Dashboard
```

- **OAuth**: Soporte de Google OAuth como alternativa al registro por email
- **Verificación**: Código de 6 dígitos enviado por email (Nodemailer vía Gmail)
- **Expiración**: Códigos expiran en 15 minutos; re-registro o `/resend-code` invalida previos

---

## 4. Arquitectura Técnica

### 4.1 Stack Tecnológico

| Capa | Tecnología |
|---|---|
| **Backend** | Node.js + Express.js |
| **Base de datos** | SQLite (archivo `database.db`) |
| **Autenticación** | JWT (8h expiry) + bcryptjs + Google OAuth (Passport.js) |
| **Tiempo real** | Socket.IO |
| **Email** | Nodemailer (Gmail SMTP) |
| **Archivos** | Multer (avatars, máx 2MB: JPEG/PNG/WebP) |
| **Frontend** | HTML + CSS + Vanilla JS (hash-based SPA) |
| **Dev** | Nodemon (auto-reload) |

### 4.2 Estructura de Archivos

| Archivo | Propósito |
|---|---|
| `server.js` | Express + SQLite + Socket.IO. Todas las rutas API (~1444 líneas) |
| `mailer.js` | Configuración Nodemailer + templates de email |
| `app.html` | Entry point de la SPA (carga todos los JS) |
| `index.html` | Landing page pública |
| `auth.js` | Autenticación cliente-side: registro, login, verificación, sesión (localStorage) |
| `js/main.js` | Router SPA hash-based, renderizado de páginas |
| `js/workers.js` | Directorio y búsqueda de trabajadores |
| `js/profile.js` | Formularios de perfil para worker/client/company |
| `js/reviews.js` | Envío y visualización de reseñas |
| `js/notifications.js` | Notificaciones cliente-side (Socket.IO + REST) |

### 4.3 Modelo de Datos

| Tabla | Propósito |
|---|---|
| `users` | Usuarios base (email, password, name, role, status, is_verified, avatar_url) |
| `verification_codes` | Códigos de verificación por email (6 dígitos, expiry) |
| `worker_profiles` | Perfil de trabajador (full_name, cedula, university, degree, work_type, bio, location, social) |
| `client_profiles` | Perfil de solicitante (full_name, location, work_needed, social) |
| `company_profiles` | Perfil de empresa (company_name, location, service_needed, social) |
| `job_requests` | Solicitudes de trabajo (client_id, worker_id, title, description, work_type, location, status) |
| `reviews` | Reseñas (reviewer_id, worker_id, job_request_id, rating 1-5, comment) |
| `notifications` | Notificaciones (user_id, type, title, message, data, is_read) |
| `listings` | Publicaciones laborales generales (user_id, type, title, description, contact) |
| `pending_requests` | Solicitudes pendientes cuando trabajador está ocupado |

---

## 5. API Reference

### 5.1 Autenticación

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| `POST` | `/api/register` | No | Crear cuenta (envía código al correo) |
| `POST` | `/api/verify-email` | No | Verificar código de 6 dígitos |
| `POST` | `/api/resend-code` | No | Reenviar código de verificación |
| `POST` | `/api/login` | No | Iniciar sesión (devuelve JWT) |
| `GET` | `/auth/google` | No | Iniciar OAuth con Google |
| `GET` | `/auth/google/callback` | No | Callback de Google OAuth |

### 5.2 Usuario y Perfil

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| `GET` | `/api/me` | Sí | Datos del usuario actual |
| `PUT` | `/api/me/role` | Sí | Seleccionar rol tras registro |
| `PUT` | `/api/me/status` | Sí | Cambiar estado worker (available/busy/unavailable) |
| `DELETE` | `/api/me` | Sí | Eliminar cuenta |
| `POST` | `/api/profile/worker` | Sí | Crear/actualizar perfil worker (upsert) |
| `POST` | `/api/profile/client` | Sí | Crear/actualizar perfil client (upsert) |
| `POST` | `/api/profile/company` | Sí | Crear/actualizar perfil company (upsert) |
| `POST` | `/api/upload-avatar` | Sí | Subir foto de perfil |

### 5.3 Directorio Público

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| `GET` | `/api/workers` | No | Listar trabajadores verificados (filtro: `?work_type=`, `?location=`) |
| `GET` | `/api/workers/:id` | No | Ver perfil detallado de un trabajador |

### 5.4 Solicitudes de Trabajo

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| `GET` | `/api/requests` | Sí | Listar solicitudes del usuario |
| `POST` | `/api/requests` | Sí | Crear nueva solicitud |
| `PUT` | `/api/requests/:id` | Sí | Actualizar estado de solicitud |
| `POST` | `/api/requests/:id/accept` | Sí | Trabajador acepta solicitud |
| `POST` | `/api/requests/:id/reject` | Sí | Trabajador rechaza solicitud (elimina) |
| `DELETE` | `/api/requests/:id` | Sí | Eliminar solicitud completada |

### 5.5 Reseñas

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| `POST` | `/api/reviews` | Sí | Dejar reseña al trabajador |
| `GET` | `/api/reviews/:workerId` | No | Ver reseñas de un trabajador |

### 5.6 Notificaciones y Listings

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| `GET` | `/api/notifications` | Sí | Obtener notificaciones del usuario |
| `PUT` | `/api/notifications/:id/read` | Sí | Marcar notificación como leída |
| `PUT` | `/api/notifications/read-all` | Sí | Marcar todas como leídas |
| `POST` | `/api/listings` | Sí | Crear publicación laboral |
| `GET` | `/api/listings` | No | Listar publicaciones laborales |
| `DELETE` | `/api/listings/:id` | Sí | Eliminar publicación propia |

---

## 6. Flujos Clave

### 6.1 Ciclo de Vida de una Solicitud

```
Cliente publica → Estado: 'available'
    ↓
Trabajador acepta → Estado: 'in_progress' (notificación al cliente)
    ↓
Trabajador completa → Estado: 'completed' (notificación al cliente)
    ↓
Cliente deja reseña → Rating 1-5 + comentario
```

### 6.2 Estados del Trabajador

| Estado | Comportamiento |
|---|---|
| `available` | Puede recibir solicitudes directamente |
| `busy` | Solicitudes se guardan como pendientes |
| `unavailable` | Solicitudes directas son auto-rechazadas (409) |

### 6.3 Notificaciones en Tiempo Real

- **Socket.IO**: Clientes emiten `register(userId)` al conectar
- **Server**: Usa `userSockets` Map para entrega dirigida
- **Persistencia**: Notificaciones se guardan en tabla `notifications` para recuperación offline
- **Tipos**: Nueva solicitud, solicitud aceptada, solicitud completada, reseña recibida

---

## 7. Configuración y Despliegue

### 7.1 Variables de Entorno (.env)

| Variable | Descripción |
|---|---|
| `PORT` | Puerto del servidor (default: 3000) |
| `JWT_SECRET` | Secreto para firmar tokens JWT |
| `EMAIL_USER` | Cuenta Gmail para envío de emails |
| `EMAIL_PASS` | App Password de Gmail (NO contraseña regular) |
| `EMAIL_FROM` | Remitente de emails |
| `GOOGLE_CLIENT_ID` | Client ID de Google OAuth |
| `GOOGLE_CLIENT_SECRET` | Client Secret de Google OAuth |
| `GOOGLE_CALLBACK_URL` | URL de callback OAuth |

### 7.2 Comandos

| Comando | Descripción |
|---|---|
| `npm install` | Instalar dependencias |
| `npm run dev` | Servidor dev con nodemon (auto-reload) |
| `npm start` | Servidor producción (`node server.js`) |

### 7.3 Seed Inicial

- Primer ejecución crea automáticamente: `admin@boscasexpress.com` / `1234`
- Base de datos `database.db` se auto-crea con todas las tablas

---

## 8. Consideraciones de Seguridad

- **Autenticación**: Todas las rutas protegidas requieren `Authorization: Bearer <token>`
- **Passwords**: Hasheados con bcryptjs
- **SQL**: Consultas parametrizadas (no interpolación de strings para datos de usuario)
- **Foreign Keys**: `PRAGMA foreign_keys = ON` explícitamente habilitado
- **Archivos**: Límite 2MB, solo JPEG/PNG/WebP permitidos
- **Sesión cliente**: localStorage bajo key `boscas_auth`

---

## 9. Limitaciones y Gotchas

| Punto | Detalle |
|---|---|
| Orden de rutas | El catch-all 404 debe ir último en `server.js` |
| Base de datos | `database.db` está en `.gitignore`; eliminarlo resetea todo |
| SPA routing | Hash-based (`#login`, `#dashboard`), sin librería de router |
| Perfil routes | Son upserts (`ON CONFLICT DO UPDATE`) |
| Rechazar solicitud | El endpoint `/reject` elimina la solicitud |
| Worker unavailable | Requests directos son rechazados automáticamente (409) |

---

## 10. Roadmap Sugerido

### Fase 1 — Mejoras Core (Prioridad Alta)
- [ ] Sistema de mensajería entre cliente y trabajador
- [ ] Filtros avanzados en directorio de trabajadores (rating, precio, disponibilidad)
- [ ] Dashboard con métricas para trabajadores (solicitudes recibidas, tasa de aceptación)
- [ ] Paginación en listados de workers y requests

### Fase 2 — Funcionalidades (Prioridad Media)
- [ ] Sistema de pagos integrado
- [ ] Notificaciones push para móvil
- [ ] Verificación de identidad con cédula
- [ ] Exportar datos (CV para workers, historial para clients)
- [ ] Modo oscuro en la interfaz

### Fase 3 — Escalamiento (Prioridad Baja)
- [ ] Migrar de SQLite a PostgreSQL para producción
- [ ] Separar frontend y backend (API REST pura)
- [ ] Integración con WhatsApp Business API
- [ ] Sistema de referidos
- [ ] Multi-idioma (español/inglés)

---

## 11. Métricas de Éxito

| Métrica | Target |
|---|---|
| Usuarios activos mensuales | +500 en primeros 6 meses |
| Tasa de matching (solicitud → completada) | >60% |
| Rating promedio de plataforma | >4.0/5.0 |
| Tiempo promedio de matching | <48 horas |
| Retención de usuarios (30 días) | >40% |

---

*Documento generado: Mayo 2026*
*Versión del producto: BoscasExpress v2.0.0*
