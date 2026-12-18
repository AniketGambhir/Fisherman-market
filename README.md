# CoastConnect — Fisher Community Market Access & Weather Safety Portal

A responsive fisher/buyer/admin web portal built with Node.js, Express and PostgreSQL (Neon-ready).

## Features
- Fisher and buyer registration/login with bcrypt password hashing and JWT sessions
- Fisher catch listings and buyer purchase requests
- Fish market price records with source and timestamp
- Live marine forecast using Open-Meteo Marine and Forecast APIs
- Portal safety alerts and admin management
- Admin overview, member list and reporting KPIs
- Responsive desktop/mobile interface

## Run locally
1. Install Node.js 20+.
2. Run `npm install`.
3. Create a PostgreSQL database and set `DATABASE_URL`.
4. Set `JWT_SECRET` to a long random secret.
5. Optionally set `ADMIN_EMAIL` and `ADMIN_PASSWORD` for the first admin account.
6. Run `npm start` and open http://localhost:10000.

## Render deployment
This repository includes `render.yaml`. Create a Render Blueprint from this repository or create a Node web service:
- Build: `npm install`
- Start: `npm start`
- Health check: `/api/health`
- Environment variables: `DATABASE_URL`, `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`

## Database
The server creates the required PostgreSQL tables and indexes on startup. Keep the database URL private. Never commit credentials or .env files.

## Data integrity and safety
The initial fish-price entries are explicitly labelled illustrative samples, not verified live market quotes. Replace them with authorized local market data sources. Weather is supplied by Open-Meteo and must not be treated as official sailing clearance. Users must follow current IMD, INCOIS, port and Coast Guard advisories.

## Phase 1 limitations
No online payments, GPS boat tracking, IoT sensors or native mobile app.
