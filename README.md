# IT Service Desk Pro — Online Edition

Node.js + Express IT Service Desk using Neon PostgreSQL for shared online data and PostgreSQL-backed login sessions.

## Features retained
- RFID sign-in and administrator password verification
- Administrator and technician roles
- RFID account creation and disabling
- Asset inventory with unique 12-digit barcodes
- Ticket creation, assignment, priorities and status workflow
- Receipt lookup by barcode
- Activity audit log
- Excel and PDF reports
- Shared PostgreSQL database and sessions

## Local setup
1. Install Node.js 20 or newer.
2. Run `npm install`.
3. Copy `.env.example` to `.env` and set `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_RFID`, `ADMIN_NAME`, and `ADMIN_PASSWORD`.
4. Run `npm start` and open `http://localhost:3000`.

The database tables and initial administrator are created automatically on first startup. A fresh database starts with the RFID and admin password configured in environment variables.

## Render + Neon
- Build command: `npm install`
- Start command: `npm start`
- Environment: `NODE_ENV=production`
- Add `DATABASE_URL` using Neon's pooled connection string.
- Add `SESSION_SECRET` (a random secret of at least 32 characters).
- Add `ADMIN_RFID`, `ADMIN_NAME`, and a strong `ADMIN_PASSWORD`.

Do not commit `.env` or share the Neon connection string. Use a private GitHub repository. Render free web services may sleep when idle; Neon free databases have usage limits. This project uses PostgreSQL so application data and sessions are not stored on Render's temporary filesystem.

## Fresh database
This online version initializes empty tables. It does not import the records from the previous local SQLite database.
