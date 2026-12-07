import "dotenv/config";
import { createApp } from "./app.js";

const required = [
  "KEYAUTH_APP_NAME",
  "KEYAUTH_OWNER_ID",
  "KEYAUTH_SECRET",
  "ADMIN_UPLOAD_TOKEN",
  "AUTH_TOKEN_SECRET",
];

for (const name of required) {
  if (!process.env[name]) throw new Error(`Missing required environment variable: ${name}`);
}
if (process.env.AUTH_TOKEN_SECRET.length < 32) {
  throw new Error("AUTH_TOKEN_SECRET must contain at least 32 characters");
}
if (process.env.ADMIN_UPLOAD_TOKEN.length < 24) {
  throw new Error("ADMIN_UPLOAD_TOKEN must contain at least 24 characters");
}

const app = createApp({
  appName: process.env.KEYAUTH_APP_NAME,
  ownerId: process.env.KEYAUTH_OWNER_ID,
  keyAuthSecret: process.env.KEYAUTH_SECRET,
  adminToken: process.env.ADMIN_UPLOAD_TOKEN,
  authTokenSecret: process.env.AUTH_TOKEN_SECRET,
  dataDir: process.env.DATA_DIR || "./data",
});

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "0.0.0.0";
app.listen(port, host, () => {
  console.log(`BAIJ STORE API listening on port ${port}`);
});