import "dotenv/config";
import { createApp } from "./app.js";

const profileIds = new Set((process.env.KEYAUTH_PROFILE_IDS || "")
  .split(",")
  .map((profileId) => profileId.trim().toLowerCase())
  .filter(Boolean));
for (const name of Object.keys(process.env)) {
  const match = name.match(/^KEYAUTH_PROFILE_([A-Z0-9_-]+)_(?:APP_NAME|OWNER_ID|SECRET)$/);
  if (match) profileIds.add(match[1].toLowerCase());
}
if (process.env.KEYAUTH_APP_NAME || process.env.KEYAUTH_OWNER_ID || process.env.KEYAUTH_SECRET) profileIds.add("dm");
const validProfileId = /^[a-z0-9][a-z0-9_-]{0,39}$/;
if ([...profileIds].some((id) => !validProfileId.test(id))) {
  throw new Error("KeyAuth profile IDs must be lowercase IDs containing letters, numbers, - or _");
}

const initialProfiles = {};
for (const profileId of profileIds) {
  const prefix = `KEYAUTH_PROFILE_${profileId.toUpperCase()}_`;
  const legacyDM = profileId === "dm";
  const appName = process.env[`${prefix}APP_NAME`] || (legacyDM ? process.env.KEYAUTH_APP_NAME : "");
  const ownerId = process.env[`${prefix}OWNER_ID`] || (legacyDM ? process.env.KEYAUTH_OWNER_ID : "");
  const keyAuthSecret = process.env[`${prefix}SECRET`] || (legacyDM ? process.env.KEYAUTH_SECRET : "");
  const present = [appName, ownerId, keyAuthSecret].filter(Boolean).length;
  if (present === 0) continue;
  if (present !== 3) throw new Error(`Incomplete legacy KeyAuth configuration for profile "${profileId}"`);
  initialProfiles[profileId] = {
    label: process.env[`${prefix}LABEL`] || profileId,
    appName,
    ownerId,
    keyAuthSecret,
  };
}

for (const name of ["ADMIN_UPLOAD_TOKEN", "AUTH_TOKEN_SECRET", "PROFILE_ENCRYPTION_KEY"]) {
  if (!process.env[name]) throw new Error(`Missing required environment variable: ${name}`);
}
if (process.env.AUTH_TOKEN_SECRET.length < 32) {
  throw new Error("AUTH_TOKEN_SECRET must contain at least 32 characters");
}
if (process.env.ADMIN_UPLOAD_TOKEN.length < 24) {
  throw new Error("ADMIN_UPLOAD_TOKEN must contain at least 24 characters");
}
const patchManagerToken = process.env.PATCH_MANAGER_TOKEN || "";
if (patchManagerToken && patchManagerToken.length < 24) {
  throw new Error("PATCH_MANAGER_TOKEN must contain at least 24 characters");
}
if (patchManagerToken && patchManagerToken === process.env.ADMIN_UPLOAD_TOKEN) {
  throw new Error("PATCH_MANAGER_TOKEN must be different from ADMIN_UPLOAD_TOKEN");
}
if (process.env.PROFILE_ENCRYPTION_KEY.length < 32) {
  throw new Error("PROFILE_ENCRYPTION_KEY must contain at least 32 characters");
}

const dataDir = process.env.DATA_DIR || "./data";
const railwayVolumePath = process.env.RAILWAY_VOLUME_MOUNT_PATH || "";
if (process.env.RAILWAY_PROJECT_ID && (!railwayVolumePath || dataDir !== railwayVolumePath)) {
  throw new Error("Railway persistent storage is required: attach a volume and set DATA_DIR to its mount path (for example, /data).");
}

const app = createApp({
  initialProfiles,
  adminToken: process.env.ADMIN_UPLOAD_TOKEN,
  patchManagerToken,
  authTokenSecret: process.env.AUTH_TOKEN_SECRET,
  profileEncryptionKey: process.env.PROFILE_ENCRYPTION_KEY,
  dataDir,
});

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "0.0.0.0";
app.listen(port, host, () => {
  console.log(`BAIJ STORE API listening on port ${port}`);
});