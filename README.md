# DuitKu — Personal Finance Tracker

Aplikasi pencatatan keuangan pribadi (*income, expense, & budgeting*) dengan arsitektur **Offline-First Sync Queue**, autentikasi **Email OTP (Resend) & Google OAuth 2.0**, database **TiDB Cloud Serverless**, serta dukungan penuh untuk **Web (Vercel)** dan **Android APK (Apache Cordova)**.

## Arsitektur Utama

- **`web/`** — Frontend mandiri berbasis HTML5, Tailwind CSS, Chart.js, Service Worker Web Push (`sw.js`), dan *Offline Outbox Queue* anti-duplikat.
- **`src/`** — Backend REST API modular menggunakan Express 5, `mysql2/promise` (TiDB TLS 1.2), JWT HS256, Resend Email OTP, Google OAuth 2.0, dan Web Push VAPID.
- **`api/index.js` & `vercel.json`** — Entrypoint *Serverless Function* siap pakai untuk deployment ke **Vercel** (mendukung mode gabungan maupun *split-domain* `duitku.mukutist.my.id` + `api-duitku.mukutist.my.id`).
- **`scripts/sync-cordova.js`** — Sinkronisasi otomatis aset `web/` ke proyek Android Cordova (`../DuitKu-Cordova/www`).

## Menjalankan Secara Lokal

1. Salin `.env.example` menjadi `.env` dan isi kredensial TiDB Cloud, Resend, serta Google OAuth:
   ```bash
   cp .env.example .env
   npm install
   ```
2. Jalankan server pengembangan:
   ```bash
   npm run dev
   ```
3. Jalankan pengujian keamanan otomatis:
   ```bash
   npm run test:security
   ```

## Deployment ke Vercel

Proyek ini mendukung dua skema deployment di Vercel dari satu repositori GitHub yang sama:

1. **Mode 1 Project (Gabungan Web + API):**
   - Import repositori ke Vercel dengan **Root Directory** = `.` (default).
   - Isi seluruh variabel dari `.env.example` pada menu **Settings → Environment Variables** (`SERVE_WEB_STATIC=true`).
2. **Mode 2 Project (*Split-Domain* `duitku.mukutist.my.id` & `api-duitku.mukutist.my.id`):**
   - **Project API (`api-duitku.mukutist.my.id`):** Root Directory = `.`, set `SERVE_WEB_STATIC=false` beserta seluruh variabel `.env`.
   - **Project Web (`duitku.mukutist.my.id`):** Root Directory = `web` (murni *Static Edge CDN* tanpa perlu variabel rahasia backend).
