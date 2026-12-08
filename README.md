# BAIJ STORE API

Railway-hosted API for server-side KeyAuth license validation and private `.dm` / `.3105` package distribution. The service stores package files on a Railway Volume; uploads are limited to the administrator token.

For end-to-end setup, DM/Dariel build instructions, profile management, revocation behavior and troubleshooting, see [GUIA_DEL_SISTEMA.md](GUIA_DEL_SISTEMA.md).

## Local run

Install Node.js 20 or newer, copy `.env.example` to `.env`, fill its variables, then run:

```powershell
npm install
$env:ADMIN_UPLOAD_TOKEN = "a-long-private-admin-token"
$env:AUTH_TOKEN_SECRET = "a-different-random-secret-at-least-32-characters"
$env:PROFILE_ENCRYPTION_KEY = "a-third-independent-random-secret-at-least-32-characters"
$env:DATA_DIR = "./data"
npm start
```

Open `http://localhost:3000/admin` to add KeyAuth profiles and upload or remove packages. Profiles are encrypted in `data/auth-profiles.enc`; keep `PROFILE_ENCRYPTION_KEY` backed up and private. Never put it or any KeyAuth secret in the iOS app or Git.

## Railway

Create one Railway service from this directory and attach a persistent Volume mounted at `/data` in the Railway dashboard; `railway.toml` does not create volumes. The Free plan allows one volume of up to 0.5 GB per project. Set `DATA_DIR=/data`, `ADMIN_UPLOAD_TOKEN` (at least 24 characters), `PATCH_MANAGER_TOKEN` (optional, at least 24 characters and different from the admin token), `AUTH_TOKEN_SECRET` (at least 32 random characters) and `PROFILE_ENCRYPTION_KEY` (at least 32 random characters, distinct from the other tokens). Give `PATCH_MANAGER_TOKEN` to patch maintainers; it cannot access KeyAuth profiles. Profiles are assigned to `high` or `low` package catalogs; DM/Dariel default to `high`, while other IDs default to `low`. On Railway, startup now fails if a volume is not attached or `DATA_DIR` does not match `RAILWAY_VOLUME_MOUNT_PATH`. A new volume starts empty: back up and migrate any still-available `./data` contents before switching paths. Railway supplies `PORT`.

Generate the HTTPS domain and set the public `WQ_AUTH_API_URL` repository variable in each IPA repository (DM, Dariel, GIAN, GUSZ and TREM BALA). The workflows ask for `auth_profile_id` when run; use the matching ID configured in the admin page.

At `/admin`, add each profile with its ID, label, exact KeyAuth App Name, Owner ID, secret and package catalog. The secret is encrypted at rest and never returned to the page. Upload files to the matching high/low catalog and Aim/Visuals subcategory; high accepts `.dm` and `.3105`, while low accepts `.3105` only. Authenticated apps can list and download only their assigned catalog. To add future products, create a profile and use its ID as the build input, without editing source code.

On first startup, complete legacy KeyAuth environment triplets can be migrated into the encrypted profile store. After verifying the profiles appear in `/admin`, remove those legacy KeyAuth variables from Railway. Do not lose or change `PROFILE_ENCRYPTION_KEY` without first securely migrating the encrypted profile store.

## API

- `POST /api/v1/auth/validate` with `{ "profileId": "dm", "license": "...", "hwid": "..." }` validates through that profile's KeyAuth app and returns a short-lived bearer token.
- `GET /api/v1/packages` lists packages in the authenticated profile's assigned catalog; requires that bearer token.
- `GET /api/v1/packages/:id/download` downloads one package; requires that bearer token.
- `GET /api/v1/admin/session` identifies the authenticated admin role; requires either admin token.
- `GET /api/v1/admin/profiles` lists profile IDs and non-secret metadata; requires the full admin token.
- `PUT /api/v1/admin/profiles/:id` creates or updates an encrypted KeyAuth profile; requires the admin token. On update, an empty secret keeps the existing one.
- `DELETE /api/v1/admin/profiles/:id` removes a KeyAuth profile; requires the admin token.
- `POST /api/v1/admin/packages` uploads one `.dm` or `.3105` multipart field named `file`; multipart fields `packageCatalog` (`high` or `low`) and `subcategory` (`Aim` or `Visuals`) are required. Requires either admin token. Optional `name` controls its display name.
- `DELETE /api/v1/admin/packages/:id` removes a package; requires either admin token.
- `/admin` is the upload page. The admin token is only held in the page memory and sent over HTTPS.

The access token expires after 15 minutes. KeyAuth secrets are only used by the API process and are never included in the API response.

Run the API checks with `npm test`.