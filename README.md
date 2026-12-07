# BAIJ STORE API

Railway-hosted API for server-side KeyAuth license validation and private `.dm` / `.3105` package distribution. The service stores package files on a Railway Volume; uploads are limited to the administrator token.

## Local run

Install Node.js 20 or newer, copy `.env.example` to `.env`, fill its variables, then run:

```powershell
npm install
$env:KEYAUTH_APP_NAME = "your-app-name"
$env:KEYAUTH_OWNER_ID = "your-owner-id"
$env:KEYAUTH_SECRET = "your-keyauth-secret"
$env:ADMIN_UPLOAD_TOKEN = "a-long-private-admin-token"
$env:AUTH_TOKEN_SECRET = "a-different-random-secret-at-least-32-characters"
$env:DATA_DIR = "./data"
npm start
```

Open `http://localhost:3000/admin` to upload or remove packages. Keep the two server secrets private and never put them in the iOS app or Git.

## Railway

Create a Railway service from this `server` directory and attach a persistent Volume mounted at `/data`. Configure these service variables in Railway:

- `KEYAUTH_APP_NAME`
- `KEYAUTH_OWNER_ID`
- `KEYAUTH_SECRET`
- `ADMIN_UPLOAD_TOKEN` (at least 24 characters)
- `AUTH_TOKEN_SECRET` (at least 32 random characters; do not reuse the admin token)
- `DATA_DIR=/data`

Railway supplies `PORT`. The service listens on `0.0.0.0`, checks `/health`, and Railway provides an HTTPS domain. Store the generated API URL for the iOS client configuration; it is public configuration, not a secret.

## API

- `POST /api/v1/auth/validate` with `{ "license": "...", "hwid": "..." }` validates through KeyAuth and returns a short-lived bearer token.
- `GET /api/v1/packages` lists available packages; requires that bearer token.
- `GET /api/v1/packages/:id/download` downloads one package; requires that bearer token.
- `POST /api/v1/admin/packages` uploads one `.dm` or `.3105` multipart field named `file`; requires the administrator bearer token. Optional `name` controls its display name.
- `DELETE /api/v1/admin/packages/:id` removes a package; requires the administrator bearer token.
- `/admin` is the upload page. The admin token is only held in the page memory and sent over HTTPS.

The access token expires after 15 minutes. KeyAuth secrets are only used by the API process and are never included in the API response.

Run the API checks with `npm test`.