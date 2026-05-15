# AGENTS.md — BoscasExpress v2.0

## Dev commands
- `npm run dev` — start dev server with nodemon (auto-reload on save)
- `npm start` — start production server (`node server.js`)
- Default port: `3000` (override with `PORT` in `.env`)
- No build step, no bundler, no tests, no linter. Static files served directly.

## Architecture
- **Monolith**: Express server (`server.js`) serves static HTML/CSS/JS from the project root.
- **Database**: SQLite file `database.db` in root. Auto-creates tables on first run.
- **Auth flow**: Register → 6-digit email verification code (15 min expiry) → role selection (worker/client/company) → JWT (8h expiry).
- **Realtime**: Socket.IO for push notifications. Clients emit `register(userId)` on connect; server uses `userSockets` Map for targeted delivery.
- **Email**: Nodemailer via Gmail. Requires `EMAIL_USER` + Gmail App Password in `EMAIL_PASS` (NOT your regular password).

## Setup
1. Copy `env.example` → `.env` and fill `JWT_SECRET`, `EMAIL_USER`, `EMAIL_PASS`, `EMAIL_FROM`.
2. `npm install`
3. `npm run dev`
4. First run seeds a test user: `admin@boscasexpress.com` / `1234`

## Key files
| File | Purpose |
|---|---|
| `server.js` | Express + SQLite + Socket.IO. All API routes live here (~1100 lines). |
| `mailer.js` | Nodemailer config + email templates. |
| `js/auth.js` | Client-side auth: register, login, verify, role select, session (localStorage). |
| `js/main.js` | SPA router, hash-based navigation, page rendering. |
| `js/workers.js` | Worker directory listing and search. |
| `js/profile.js` | Profile forms for worker/client/company. |
| `js/reviews.js` | Review submission and display. |
| `js/notifications.js` | Client-side notification handling (Socket.IO + REST). |
| `app.html` | Main SPA entry point (all JS loaded here). |
| `index.html` | Landing page (public, no auth). |

## Important conventions
- **Auth**: All protected routes require `Authorization: Bearer <token>` header. Client stores session in `localStorage` under key `boscas_auth`. Use `getAuthHeaders()` helper in `js/auth.js`.
- **Profile routes**: `POST /api/profile/{worker,client,company}` are upserts (`ON CONFLICT(user_id) DO UPDATE`). Each auto-sets the user's role in the `users` table.
- **Workers directory**: `GET /api/workers` is public (no auth). Supports optional `?work_type=` and `?location=` query filters (LIKE matching).
- **Request lifecycle**: `available` → `in_progress` → `completed`. Workers accept/reject via dedicated endpoints (`/api/requests/:id/accept`, `/api/requests/:id/reject`). Reject deletes the request.
- **Status values**: Worker status is `available`, `busy`, or `unavailable`. If `unavailable`, direct requests are auto-rejected (409). If `busy`, requests are saved but flagged as pending.
- **404 route**: Must remain last in `server.js`. API paths return JSON; other paths serve `404.html`.

## Gotchas
- Do NOT reorder middleware or routes in `server.js` — the 404 catch-all must be at the bottom.
- `database.db` is gitignored. Deleting it resets everything and re-seeds the test user.
- SQLite uses `PRAGMA foreign_keys = ON` — the server enables this explicitly.
- All SQL uses parameterized queries (no string interpolation for user data).
- The frontend is a hash-based SPA (`#login`, `#dashboard`, etc.) — no client-side router library.
- Email verification codes expire after 15 minutes; re-registration or `/api/resend-code` invalidates previous codes.
