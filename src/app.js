import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import express from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import multer from "multer";

const KEYAUTH_URL = "https://keyauth.win/api/1.2/";
const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
const MAX_UPLOAD_BYTES = 512 * 1024 * 1024;
const PACKAGE_ID_PATTERN = /^[0-9a-f-]{36}$/i;
const PUBLIC_DIR = fileURLToPath(new URL("../public", import.meta.url));

function constantTimeEqual(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function keyAuthBoolean(value) {
  if (value === true || value === 1) return true;
  if (typeof value !== "string") return false;
  return ["true", "1", "yes"].includes(value.trim().toLowerCase());
}

function signAccessToken(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${signature}`;
}

function verifyAccessToken(token, secret, hwid) {
  if (typeof token !== "string") return false;
  if (typeof hwid !== "string" || !hwid.length || hwid.length > 128) return false;
  const [body, signature, extra] = token.split(".");
  if (!body || !signature || extra) return false;
  const expected = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  if (!constantTimeEqual(signature, expected)) return false;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    const hwidHash = createHash("sha256").update(hwid).digest("hex");
    return Number.isInteger(payload.exp) && payload.exp > Math.floor(Date.now() / 1000) &&
      constantTimeEqual(payload.hwidHash, hwidHash);
  } catch {
    return false;
  }
}

async function sha256File(filePath) {
  const hash = createHash("sha256");
  await pipeline(fs.createReadStream(filePath), hash);
  return hash.digest("hex");
}

function safeDisplayName(value, fallback) {
  if (typeof value !== "string") return fallback;
  const name = path.basename(value).replace(/[\u0000-\u001f]/g, "").trim();
  return name.slice(0, 120) || fallback;
}

export function createApp({
  appName,
  ownerId,
  keyAuthSecret,
  adminToken,
  authTokenSecret,
  dataDir,
  fetchImpl = fetch,
}) {
  const root = path.resolve(dataDir);
  const packagesDir = path.join(root, "packages");
  const uploadsDir = path.join(root, "uploads");
  const app = express();
  const upload = multer({
    dest: uploadsDir,
    limits: { fileSize: MAX_UPLOAD_BYTES, files: 1 },
    fileFilter: (_request, file, callback) => {
      const extension = path.extname(file.originalname).toLowerCase();
      if (extension !== ".dm" && extension !== ".3105") {
        callback(new Error("Only .dm and .3105 files are accepted"));
        return;
      }
      callback(null, true);
    },
  });

  fs.mkdirSync(packagesDir, { recursive: true });
  fs.mkdirSync(uploadsDir, { recursive: true });

  app.disable("x-powered-by");
  app.use(helmet());
  app.use(express.json({ limit: "16kb" }));
  app.use(express.static(PUBLIC_DIR, { index: false }));

  app.get("/", (_request, response) => response.redirect(302, "/admin"));
  app.get("/admin", (_request, response) => response.sendFile(path.join(PUBLIC_DIR, "admin.html")));
  app.get("/health", (_request, response) => response.json({ ok: true }));

  const validateLimit = rateLimit({ windowMs: 60_000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false });
  app.post("/api/v1/auth/validate", validateLimit, async (request, response) => {
    const license = typeof request.body?.license === "string" ? request.body.license.trim() : "";
    const hwid = typeof request.body?.hwid === "string" ? request.body.hwid.trim() : "";
    if (!license || license.length > 512 || !hwid || hwid.length > 128) {
      return response.status(400).json({ success: false, message: "Licencia o identificador de dispositivo inválido." });
    }

    try {
      const initResponse = await fetchImpl(KEYAUTH_URL, {
        method: "POST",
        redirect: "error",
        headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": "KeyAuth" },
        body: new URLSearchParams({ type: "init", name: appName, ownerid: ownerId, secret: keyAuthSecret, ver: "1.0" }),
        signal: AbortSignal.timeout(15_000),
      });
      const init = await initResponse.json();
      if (!initResponse.ok || !keyAuthBoolean(init?.success) || typeof init?.sessionid !== "string") {
        return response.status(502).json({ success: false, message: "No se pudo iniciar la validación con KeyAuth." });
      }

      const licenseResponse = await fetchImpl(KEYAUTH_URL, {
        method: "POST",
        redirect: "error",
        headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": "KeyAuth" },
        body: new URLSearchParams({
          type: "license", key: license, hwid, sessionid: init.sessionid, name: appName, ownerid: ownerId,
        }),
        signal: AbortSignal.timeout(15_000),
      });
      const result = await licenseResponse.json();
      if (!licenseResponse.ok || !keyAuthBoolean(result?.success)) {
        return response.status(401).json({
          success: false,
          message: typeof result?.message === "string" ? result.message.slice(0, 180) : "Licencia inválida o vencida.",
          status: [result?.status, result?.result, result?.expiry].filter((part) => typeof part === "string").join(" ").slice(0, 180),
        });
      }

      const info = result.info && typeof result.info === "object" ? result.info : {};
      const serverHwid = typeof result.hwid === "string" ? result.hwid : typeof info.hwid === "string" ? info.hwid : "";
      if (serverHwid && serverHwid !== hwid) {
        return response.status(401).json({ success: false, message: "La licencia está vinculada a otro dispositivo.", status: "hwid_mismatch" });
      }

      const now = Math.floor(Date.now() / 1000);
      const accessToken = signAccessToken({ exp: now + ACCESS_TOKEN_TTL_SECONDS, hwidHash: createHash("sha256").update(hwid).digest("hex") }, authTokenSecret);
      const expiryFields = ["expiry", "expires", "expires_at", "expiration", "expirationDate", "expiration_date", "expiresAt", "created", "created_at", "creation", "creation_date", "date", "used", "used_at", "lastlogin", "last_login"];
      const safeInfo = {};
      for (const field of expiryFields) {
        if (info[field] !== undefined) safeInfo[field] = info[field];
      }
      if (Array.isArray(info.subscriptions)) {
        safeInfo.subscriptions = info.subscriptions.slice(0, 20).map((subscription) => {
          if (!subscription || typeof subscription !== "object") return {};
          const safeSubscription = {};
          for (const field of ["expiry", "expires", "expires_at", "expiration", "expirationDate", "expiration_date", "expiresAt", "timeleft"]) {
            if (subscription[field] !== undefined) safeSubscription[field] = subscription[field];
          }
          return safeSubscription;
        });
      }
      return response.json({
        success: true,
        accessToken,
        expiresIn: ACCESS_TOKEN_TTL_SECONDS,
        status: [result.status, result.result, result.expiry].filter((part) => typeof part === "string").join(" ").slice(0, 180),
        expiry: result.expiry ?? info.expiry ?? null,
        hwid: serverHwid,
        info: safeInfo,
      });
    } catch {
      return response.status(502).json({ success: false, message: "No se pudo conectar con KeyAuth. Inténtalo de nuevo." });
    }
  });

  function requireAccess(request, response, next) {
    const token = request.get("authorization")?.match(/^Bearer (.+)$/i)?.[1];
    if (!verifyAccessToken(token, authTokenSecret, request.get("x-device-id"))) {
      return response.status(401).json({ error: "Sesión no válida o vencida." });
    }
    next();
  }

  function requireAdmin(request, response, next) {
    const token = request.get("authorization")?.match(/^Bearer (.+)$/i)?.[1];
    if (!token || !constantTimeEqual(token, adminToken)) return response.status(401).json({ error: "No autorizado." });
    next();
  }

  async function getPackages() {
    const entries = await fsp.readdir(packagesDir, { withFileTypes: true });
    const results = [];
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      const id = entry.name.slice(0, -5);
      if (!PACKAGE_ID_PATTERN.test(id)) continue;
      try {
        const metadata = JSON.parse(await fsp.readFile(path.join(packagesDir, entry.name), "utf8"));
        const filePath = path.join(packagesDir, `${id}${metadata.extension}`);
        const stat = await fsp.stat(filePath);
        if (!stat.isFile()) continue;
        results.push({ ...metadata, id, size: stat.size });
      } catch {
        continue;
      }
    }
    return results.sort((left, right) => left.name.localeCompare(right.name));
  }

  app.get("/api/v1/packages", requireAccess, async (_request, response, next) => {
    try {
      response.json({ packages: await getPackages() });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/v1/packages/:id/download", requireAccess, async (request, response, next) => {
    if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Archivo no encontrado." });
    try {
      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      const filePath = path.join(packagesDir, `${request.params.id}${metadata.extension}`);
      response.setHeader("Content-Type", "application/octet-stream");
      response.setHeader("Content-Disposition", `attachment; filename="${request.params.id}${metadata.extension}"`);
      response.setHeader("X-Package-SHA256", metadata.sha256);
      response.sendFile(filePath, (error) => { if (error && !response.headersSent) next(error); });
    } catch (error) {
      if (error.code === "ENOENT" || error instanceof SyntaxError) return response.status(404).json({ error: "Archivo no encontrado." });
      next(error);
    }
  });

  app.get("/api/v1/admin/packages", requireAdmin, async (_request, response, next) => {
    try {
      response.json({ packages: await getPackages() });
    } catch (error) {
      next(error);
    }
  });

  app.post("/api/v1/admin/packages", requireAdmin, upload.single("file"), async (request, response, next) => {
    if (!request.file) return response.status(400).json({ error: "Selecciona un archivo .dm o .3105." });
    const id = crypto.randomUUID();
    const extension = path.extname(request.file.originalname).toLowerCase();
    const name = safeDisplayName(request.body?.name, path.basename(request.file.originalname, extension));
    try {
      const sha256 = await sha256File(request.file.path);
      await fsp.rename(request.file.path, path.join(packagesDir, `${id}${extension}`));
      const metadata = { name, originalName: safeDisplayName(request.file.originalname, `${id}${extension}`), extension, sha256, uploadedAt: new Date().toISOString() };
      await fsp.writeFile(path.join(packagesDir, `${id}.json`), JSON.stringify(metadata), { flag: "wx" });
      return response.status(201).json({ package: { ...metadata, id, size: request.file.size } });
    } catch (error) {
      await fsp.rm(path.join(packagesDir, `${id}${extension}`), { force: true }).catch(() => {});
      next(error);
    } finally {
      await fsp.rm(request.file.path, { force: true }).catch(() => {});
    }
  });

  app.delete("/api/v1/admin/packages/:id", requireAdmin, async (request, response, next) => {
    if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Archivo no encontrado." });
    try {
      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      await Promise.all([
        fsp.rm(path.join(packagesDir, `${request.params.id}${metadata.extension}`), { force: true }),
        fsp.rm(metadataPath, { force: true }),
      ]);
      response.status(204).end();
    } catch (error) {
      if (error.code === "ENOENT" || error instanceof SyntaxError) return response.status(404).json({ error: "Archivo no encontrado." });
      next(error);
    }
  });

  app.use((error, _request, response, _next) => {
    if (error instanceof multer.MulterError) {
      const status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
      return response.status(status).json({ error: status === 413 ? "El archivo supera el límite de 512 MB." : "No se pudo procesar la subida." });
    }
    if (error.message === "Only .dm and .3105 files are accepted") {
      return response.status(415).json({ error: "Solo se aceptan archivos .dm y .3105." });
    }
    console.error("request failed:", error.message);
    return response.status(500).json({ error: "Error interno del servidor." });
  });

  return app;
}