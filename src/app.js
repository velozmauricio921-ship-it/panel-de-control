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
const ACCESS_TOKEN_VERSION = 2;
const ACCESS_TOKEN_TTL_SECONDS = 90;
const ACTIVE_DEVICE_WINDOW_MS = 5 * 60 * 1000;
const MAX_UPLOAD_BYTES = 512 * 1024 * 1024;
const MAX_BANNER_BYTES = 20 * 1024 * 1024;
const MAX_PACKAGE_IMAGE_BYTES = 8 * 1024 * 1024;
const PACKAGE_ID_PATTERN = /^[0-9a-f-]{36}$/i;
const PROFILE_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const PATCH_SUBCATEGORIES = new Set(["Aim", "Holos", "Texturas"]);
const PACKAGE_IMAGE_EXTENSIONS = new Set([".jpg", ".jpeg", ".png", ".webp"]);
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

function verifyAccessToken(token, secret, hwid, authProfiles) {
  if (typeof token !== "string") return null;
  if (typeof hwid !== "string" || !hwid.length || hwid.length > 128) return null;
  const [body, signature, extra] = token.split(".");
  if (!body || !signature || extra) return null;
  const expected = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  if (!constantTimeEqual(signature, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    const hwidHash = createHash("sha256").update(hwid).digest("hex");
    const valid = payload.tokenVersion === ACCESS_TOKEN_VERSION &&
      Number.isInteger(payload.exp) && payload.exp > Math.floor(Date.now() / 1000) &&
      constantTimeEqual(payload.hwidHash, hwidHash) &&
      typeof payload.profileId === "string" && Object.hasOwn(authProfiles, payload.profileId) &&
      authProfiles[payload.profileId].paused !== true;
    return valid ? payload : null;
  } catch {
    return null;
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

function defaultPackageCatalog(profileId) {
  return profileId === "dm" || profileId === "dariel" ? "high" : "low";
}

function normalizePatchSubcategory(value) {
  if (PATCH_SUBCATEGORIES.has(value)) return value;
  return value === "Visuals" ? "Texturas" : "Aim";
}

async function detectPackageImageExtension(filePath) {
  const file = await fsp.open(filePath, "r");
  try {
    const header = Buffer.alloc(12);
    const { bytesRead } = await file.read(header, 0, header.length, 0);
    if (bytesRead >= 8 && header.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return ".png";
    if (bytesRead >= 3 && header[0] === 0xff && header[1] === 0xd8 && header[2] === 0xff) return ".jpg";
    if (bytesRead >= 12 && header.toString("ascii", 0, 4) === "RIFF" && header.toString("ascii", 8, 12) === "WEBP") return ".webp";
    return null;
  } finally {
    await file.close();
  }
}

function packageImageContentType(extension) {
  return ({ ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp" })[extension] || null;
}

function normalizeProfile(profile, fallbackCatalog = "low") {
  if (!profile || typeof profile !== "object") return null;
  const label = typeof profile.label === "string" ? profile.label.trim().slice(0, 80) : "";
  const appName = typeof profile.appName === "string" ? profile.appName.trim().slice(0, 120) : "";
  const ownerId = typeof profile.ownerId === "string" ? profile.ownerId.trim().slice(0, 200) : "";
  const secret = typeof profile.keyAuthSecret === "string" ? profile.keyAuthSecret : "";
  const packageCatalog = profile.packageCatalog === "high" || profile.packageCatalog === "low"
    ? profile.packageCatalog
    : fallbackCatalog;
  if (!label || !appName || !ownerId || !secret || secret.length > 4096) return null;
  return { label, appName, ownerId, keyAuthSecret: secret, paused: profile.paused === true, packageCatalog };
}

function encryptProfiles(profiles, encryptionKey) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);
  const plaintext = Buffer.from(JSON.stringify(profiles), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return JSON.stringify({
    version: 1,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  });
}

function decryptProfiles(serialized, encryptionKey) {
  const envelope = JSON.parse(serialized);
  if (envelope.version !== 1) throw new Error("Unsupported encrypted profile store version");
  const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey, Buffer.from(envelope.iv, "base64"));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]);
  const parsed = JSON.parse(plaintext.toString("utf8"));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid encrypted profile store");
  const profiles = {};
  for (const [profileId, value] of Object.entries(parsed)) {
    const profile = normalizeProfile(value, defaultPackageCatalog(profileId));
    if (!PROFILE_ID_PATTERN.test(profileId) || !profile) throw new Error("Invalid profile data in encrypted store");
    profiles[profileId] = profile;
  }
  return profiles;
}

export function createApp({
  initialProfiles = {},
  adminToken,
  patchManagerToken,
  authTokenSecret,
  profileEncryptionKey,
  dataDir,
  fetchImpl = fetch,
}) {
  const root = path.resolve(dataDir);
  const packagesDir = path.join(root, "packages");
  const bannersDir = path.join(root, "banners");
  const cardBackgroundsDir = path.join(root, "card-backgrounds");
  const uploadsDir = path.join(root, "uploads");
  const profilesPath = path.join(root, "auth-profiles.enc");
  if (typeof profileEncryptionKey !== "string" || profileEncryptionKey.length < 32) {
    throw new Error("PROFILE_ENCRYPTION_KEY must contain at least 32 characters");
  }
  const encryptionKey = createHash("sha256").update(profileEncryptionKey, "utf8").digest();
  let authProfiles;
  const activeDevices = new Map();
  const packageUploadStorage = {
    _handleFile(_request, file, callback) {
      const maxBytes = file.fieldname === "image" ? MAX_PACKAGE_IMAGE_BYTES : MAX_UPLOAD_BYTES;
      const filename = crypto.randomUUID();
      const filePath = path.join(uploadsDir, filename);
      const output = fs.createWriteStream(filePath, { flags: "wx" });
      let size = 0;
      let exceeded = false;
      let callbackCalled = false;
      const finish = (error, info) => {
        if (callbackCalled) return;
        callbackCalled = true;
        callback(error, info);
      };

      file.stream.on("data", (chunk) => {
        if (exceeded) return;
        size += chunk.length;
        if (size > maxBytes) {
          exceeded = true;
          file.stream.unpipe(output);
          output.destroy();
          file.stream.resume();
        }
      });
      file.stream.on("error", (error) => output.destroy(error));
      output.once("error", (error) => {
        fs.rm(filePath, { force: true }, () => finish(error));
      });
      output.once("close", () => {
        if (exceeded) {
          const error = new multer.MulterError("LIMIT_FILE_SIZE", file.fieldname);
          error.code = "LIMIT_PACKAGE_IMAGE_SIZE";
          fs.rm(filePath, { force: true }, () => finish(error));
        }
      });
      output.once("finish", () => {
        if (!exceeded) finish(null, { destination: uploadsDir, filename, path: filePath, size });
      });
      file.stream.pipe(output);
    },
    _removeFile(_request, file, callback) {
      fs.rm(file.path, { force: true }, callback);
    },
  };

  function recordActiveDevice(profileId, hwid) {
    if (!profileId || !hwid) return;
    const now = Date.now();
    const deviceHash = crypto.createHmac("sha256", authTokenSecret).update(hwid).digest("hex");
    let devices = activeDevices.get(profileId);
    if (!devices) {
      devices = new Map();
      activeDevices.set(profileId, devices);
    }
    devices.set(deviceHash, now);
    for (const [hash, lastSeen] of devices) {
      if (now - lastSeen > ACTIVE_DEVICE_WINDOW_MS) devices.delete(hash);
    }
  }

  function activeDeviceCount(profileId) {
    const devices = activeDevices.get(profileId);
    if (!devices) return 0;
    const cutoff = Date.now() - ACTIVE_DEVICE_WINDOW_MS;
    for (const [hash, lastSeen] of devices) {
      if (lastSeen < cutoff) devices.delete(hash);
    }
    if (!devices.size) activeDevices.delete(profileId);
    return devices.size;
  }

  function persistProfiles(profiles) {
    const temporaryPath = `${profilesPath}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(temporaryPath, encryptProfiles(profiles, encryptionKey), { mode: 0o600 });
    fs.renameSync(temporaryPath, profilesPath);
  }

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
  const uploadBanner = multer({
    dest: uploadsDir,
    limits: { fileSize: MAX_BANNER_BYTES, files: 1 },
    fileFilter: (_request, file, callback) => {
      if (path.extname(file.originalname).toLowerCase() !== ".gif") {
        callback(new Error("Only .gif files are accepted"));
        return;
      }
      callback(null, true);
    },
  });
  const uploadPackage = multer({
    storage: packageUploadStorage,
    limits: { fileSize: MAX_UPLOAD_BYTES, files: 2 },
    fileFilter: (_request, file, callback) => {
      const extension = path.extname(file.originalname).toLowerCase();
      if (file.fieldname === "file" && (extension === ".dm" || extension === ".3105")) {
        callback(null, true);
        return;
      }
      if (file.fieldname === "image" && PACKAGE_IMAGE_EXTENSIONS.has(extension)) {
        callback(null, true);
        return;
      }
      callback(new Error(file.fieldname === "image"
        ? "Only .jpg, .jpeg, .png and .webp images are accepted"
        : "Only .dm and .3105 files are accepted"));
    },
  }).fields([{ name: "file", maxCount: 1 }, { name: "image", maxCount: 1 }]);

  const uploadPackageImage = multer({
    dest: uploadsDir,
    limits: { fileSize: MAX_PACKAGE_IMAGE_BYTES, files: 1, fields: 2, fieldSize: 128 },
    fileFilter: (_request, file, callback) => {
      if (file.fieldname === "image" && PACKAGE_IMAGE_EXTENSIONS.has(path.extname(file.originalname).toLowerCase())) {
        callback(null, true);
        return;
      }
      callback(new Error("Only .jpg, .jpeg, .png and .webp images are accepted"));
    },
  }).single("image");

  fs.mkdirSync(packagesDir, { recursive: true });
  fs.mkdirSync(bannersDir, { recursive: true });
  fs.mkdirSync(cardBackgroundsDir, { recursive: true });
  fs.mkdirSync(uploadsDir, { recursive: true });
  if (fs.existsSync(profilesPath)) {
    try {
      authProfiles = decryptProfiles(fs.readFileSync(profilesPath, "utf8"), encryptionKey);
    } catch (error) {
      throw new Error(`Could not decrypt KeyAuth profiles. Check PROFILE_ENCRYPTION_KEY: ${error.message}`);
    }
  } else {
    authProfiles = {};
    for (const [profileId, value] of Object.entries(initialProfiles)) {
      const profile = normalizeProfile(value, defaultPackageCatalog(profileId));
      if (!PROFILE_ID_PATTERN.test(profileId) || !profile) throw new Error(`Invalid initial KeyAuth profile: ${profileId}`);
      authProfiles[profileId] = profile;
    }
    persistProfiles(authProfiles);
  }

  app.disable("x-powered-by");
  app.use(helmet());
  app.use(express.json({ limit: "16kb" }));
  app.use(express.static(PUBLIC_DIR, { index: false }));

  app.get("/", (_request, response) => response.redirect(302, "/admin"));
  app.get("/admin", (_request, response) => response.sendFile(path.join(PUBLIC_DIR, "admin.html")));
  app.get("/health", (_request, response) => response.json({ ok: true }));
  app.use("/api/v1/admin", rateLimit({ windowMs: 60_000, limit: 180, standardHeaders: "draft-7", legacyHeaders: false }));

  const validateLimit = rateLimit({ windowMs: 60_000, limit: 240, standardHeaders: "draft-7", legacyHeaders: false });
  app.post("/api/v1/auth/validate", validateLimit, async (request, response) => {
    const profileId = typeof request.body?.profileId === "string" ? request.body.profileId.trim().toLowerCase() : "";
    const profile = Object.hasOwn(authProfiles, profileId) ? authProfiles[profileId] : null;
    const license = typeof request.body?.license === "string" ? request.body.license.trim() : "";
    const hwid = typeof request.body?.hwid === "string" ? request.body.hwid.trim() : "";
    if (!profile || profile.paused) {
      return response.status(401).json({
        success: false,
        status: profile?.paused ? "profile_paused" : "profile_unavailable",
        message: profile?.paused
          ? "Este perfil de autenticación está pausado. Inténtalo de nuevo cuando se reactive."
          : "Este perfil de autenticación ya no está disponible. Inicia sesión de nuevo cuando se restaure.",
      });
    }
    if (!license || license.length > 512 || !hwid || hwid.length > 128) {
      return response.status(400).json({ success: false, message: "Licencia o identificador de dispositivo inválido." });
    }

    try {
      const initResponse = await fetchImpl(KEYAUTH_URL, {
        method: "POST",
        redirect: "error",
        headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": "KeyAuth" },
        body: new URLSearchParams({ type: "init", name: profile.appName, ownerid: profile.ownerId, secret: profile.keyAuthSecret, ver: "1.0" }),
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
          type: "license", key: license, hwid, sessionid: init.sessionid, name: profile.appName, ownerid: profile.ownerId,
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
      const accessToken = signAccessToken({
        tokenVersion: ACCESS_TOKEN_VERSION,
        exp: now + ACCESS_TOKEN_TTL_SECONDS,
        profileId,
        hwidHash: createHash("sha256").update(hwid).digest("hex"),
      }, authTokenSecret);
      recordActiveDevice(profileId, hwid);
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
    const payload = verifyAccessToken(token, authTokenSecret, request.get("x-device-id"), authProfiles);
    if (!payload) {
      return response.status(401).json({ error: "Sesión no válida o vencida." });
    }
    recordActiveDevice(payload.profileId, request.get("x-device-id"));
    request.profileId = payload.profileId;
    next();
  }

  function getAdminRole(request) {
    const token = request.get("authorization")?.match(/^Bearer (.+)$/i)?.[1];
    if (!token) return null;
    if (constantTimeEqual(token, adminToken)) return "owner";
    if (patchManagerToken && constantTimeEqual(token, patchManagerToken)) return "patch-manager";
    return null;
  }

  function requirePackageManager(request, response, next) {
    if (!getAdminRole(request)) return response.status(401).json({ error: "No autorizado." });
    next();
  }

  function requireAdmin(request, response, next) {
    const role = getAdminRole(request);
    if (!role) return response.status(401).json({ error: "No autorizado." });
    if (role !== "owner") return response.status(403).json({ error: "Este token solo permite administrar paquetes." });
    next();
  }

  function packageVisibleToProfile(metadata, profileId) {
    if (typeof metadata.profileId === "string") return metadata.profileId === profileId;
    const packageCatalog = metadata.packageCatalog === "low" ? "low" : "high";
    return authProfiles[profileId]?.packageCatalog === packageCatalog;
  }

  async function getPackages(profileId = null) {
    const entries = await fsp.readdir(packagesDir, { withFileTypes: true });
    const results = [];
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      const id = entry.name.slice(0, -5);
      if (!PACKAGE_ID_PATTERN.test(id)) continue;
      try {
        const metadata = JSON.parse(await fsp.readFile(path.join(packagesDir, entry.name), "utf8"));
        const subcategory = normalizePatchSubcategory(metadata.subcategory);
        if (profileId && !packageVisibleToProfile(metadata, profileId)) continue;
        const filePath = path.join(packagesDir, `${id}${metadata.extension}`);
        const stat = await fsp.stat(filePath);
        if (!stat.isFile()) continue;
        const imageExtension = PACKAGE_IMAGE_EXTENSIONS.has(metadata.imageExtension) ? metadata.imageExtension : null;
        results.push({
          ...metadata,
          subcategory,
          id,
          size: stat.size,
          ...(imageExtension ? { imageUrl: `/api/v1/packages/${id}/image` } : {}),
        });
      } catch {
        continue;
      }
    }
    return results.sort((left, right) => left.name.localeCompare(right.name));
  }

  app.get("/api/v1/packages", requireAccess, async (_request, response, next) => {
    try {
      response.json({ packages: await getPackages(_request.profileId) });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/v1/packages/:id/download", requireAccess, async (request, response, next) => {
    if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Archivo no encontrado." });
    try {
      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      if (!packageVisibleToProfile(metadata, request.profileId)) return response.status(404).json({ error: "Archivo no encontrado." });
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

  app.get("/api/v1/packages/:id/image", requireAccess, async (request, response, next) => {
    if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Imagen no encontrada." });
    try {
      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      if (!packageVisibleToProfile(metadata, request.profileId)) return response.status(404).json({ error: "Imagen no encontrada." });
      const extension = PACKAGE_IMAGE_EXTENSIONS.has(metadata.imageExtension) ? metadata.imageExtension : null;
      if (!extension) return response.status(404).json({ error: "Este paquete no tiene imagen." });
      const filePath = path.join(packagesDir, `${request.params.id}${extension}`);
      response.setHeader("Content-Type", packageImageContentType(extension));
      response.setHeader("Cache-Control", "no-store");
      response.setHeader("X-Content-Type-Options", "nosniff");
      response.sendFile(filePath, (error) => { if (error && !response.headersSent) next(error); });
    } catch (error) {
      if (error.code === "ENOENT" || error instanceof SyntaxError) return response.status(404).json({ error: "Imagen no encontrada." });
      next(error);
    }
  });

  app.get("/api/v1/packages/banner", requireAccess, async (request, response, next) => {
    const filePath = path.join(bannersDir, `${request.profileId}.gif`);
    try {
      await fsp.access(filePath, fs.constants.R_OK);
      response.setHeader("Content-Type", "image/gif");
      response.setHeader("Cache-Control", "no-store");
      response.setHeader("X-Content-Type-Options", "nosniff");
      response.sendFile(filePath, (error) => { if (error && !response.headersSent) next(error); });
    } catch (error) {
      if (error.code === "ENOENT") return response.status(404).json({ error: "No hay un GIF para este perfil." });
      next(error);
    }
  });

  app.get("/api/v1/packages/card-background", requireAccess, async (request, response, next) => {
    const filePath = path.join(cardBackgroundsDir, `${request.profileId}.gif`);
    try {
      await fsp.access(filePath, fs.constants.R_OK);
      response.setHeader("Content-Type", "image/gif");
      response.setHeader("Cache-Control", "no-store");
      response.setHeader("X-Content-Type-Options", "nosniff");
      response.sendFile(filePath, (error) => { if (error && !response.headersSent) next(error); });
    } catch (error) {
      if (error.code === "ENOENT") return response.status(404).json({ error: "No hay un GIF de tarjetas para este perfil." });
      next(error);
    }
  });

  app.get("/api/v1/admin/session", requirePackageManager, (request, response) => {
    response.json({ role: getAdminRole(request) });
  });

  app.get("/api/v1/admin/packages", requirePackageManager, async (_request, response, next) => {
    try {
      const profileId = typeof _request.query.profileId === "string" ? _request.query.profileId.toLowerCase() : null;
      if (profileId && (!PROFILE_ID_PATTERN.test(profileId) || !Object.hasOwn(authProfiles, profileId)))
        return response.status(400).json({ error: "Selecciona un perfil existente." });
      response.json({ packages: await getPackages(profileId) });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/v1/admin/packages/:id/download", requireAdmin, async (request, response, next) => {
    if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Archivo no encontrado." });
    try {
      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      const filePath = path.join(packagesDir, `${request.params.id}${metadata.extension}`);
      const downloadName = safeDisplayName(metadata.originalName, `${request.params.id}${metadata.extension}`).replace(/["\\]/g, "_");
      response.setHeader("Content-Type", "application/octet-stream");
      response.setHeader("Content-Disposition", `attachment; filename="${downloadName}"`);
      response.sendFile(filePath, (error) => { if (error && !response.headersSent) next(error); });
    } catch (error) {
      if (error.code === "ENOENT" || error instanceof SyntaxError) return response.status(404).json({ error: "Archivo no encontrado." });
      next(error);
    }
  });

  app.patch("/api/v1/admin/packages/:id", requirePackageManager, uploadPackageImage, async (request, response, next) => {
    try {
      if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Archivo no encontrado." });
      const requestedSubcategory = request.body?.subcategory;
      const hasSubcategory = requestedSubcategory !== undefined;
      const removeImage = request.body?.removeImage === "true" || request.body?.removeImage === true;
      if (hasSubcategory && !PATCH_SUBCATEGORIES.has(requestedSubcategory) && requestedSubcategory !== "Visuals")
        return response.status(400).json({ error: "Selecciona Aim, Holos o Texturas como clasificación." });
      if (request.body?.removeImage !== undefined && request.body.removeImage !== "true" && request.body.removeImage !== "false" &&
          request.body.removeImage !== true && request.body.removeImage !== false)
        return response.status(400).json({ error: "El valor para quitar la imagen no es válido." });
      if (request.file && removeImage) return response.status(400).json({ error: "Elige una imagen nueva o quitar la actual, no ambas opciones." });
      if (!hasSubcategory && !request.file && !removeImage)
        return response.status(400).json({ error: "Indica una categoría o una acción para la imagen." });

      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      const oldImageExtension = PACKAGE_IMAGE_EXTENSIONS.has(metadata.imageExtension) ? metadata.imageExtension : null;
      const newImageExtension = request.file ? await detectPackageImageExtension(request.file.path) : null;
      if (request.file && !newImageExtension)
        return response.status(415).json({ error: "La foto debe ser una imagen PNG, JPEG o WebP válida." });

      if (hasSubcategory) metadata.subcategory = normalizePatchSubcategory(requestedSubcategory);
      if (request.file) metadata.imageExtension = newImageExtension;
      else if (removeImage) delete metadata.imageExtension;

      const temporaryMetadataPath = `${metadataPath}.${crypto.randomUUID()}.tmp`;
      const stagedImagePath = request.file
        ? path.join(packagesDir, `${request.params.id}.${crypto.randomUUID()}.tmp`)
        : null;
      const newImagePath = newImageExtension ? path.join(packagesDir, `${request.params.id}${newImageExtension}`) : null;
      const oldImagePath = oldImageExtension ? path.join(packagesDir, `${request.params.id}${oldImageExtension}`) : null;
      let backupImagePath = null;
      let imageInstalled = false;
      let metadataCommitted = false;
      try {
        await fsp.writeFile(temporaryMetadataPath, JSON.stringify(metadata), { flag: "wx" });
        if (request.file) {
          await fsp.rename(request.file.path, stagedImagePath);
          if (oldImagePath && oldImageExtension === newImageExtension && await fsp.access(oldImagePath).then(() => true, () => false)) {
            backupImagePath = `${oldImagePath}.${crypto.randomUUID()}.bak`;
            await fsp.rename(oldImagePath, backupImagePath);
          }
          await fsp.rename(stagedImagePath, newImagePath);
          imageInstalled = true;
        }
        await fsp.rename(temporaryMetadataPath, metadataPath);
        metadataCommitted = true;
        if (oldImagePath && (removeImage || (request.file && oldImageExtension !== newImageExtension)))
          await fsp.rm(oldImagePath, { force: true });
        if (backupImagePath) await fsp.rm(backupImagePath, { force: true });
      } catch (error) {
        await fsp.rm(temporaryMetadataPath, { force: true }).catch(() => {});
        if (stagedImagePath) await fsp.rm(stagedImagePath, { force: true }).catch(() => {});
        if (!metadataCommitted && imageInstalled) await fsp.rm(newImagePath, { force: true }).catch(() => {});
        if (!metadataCommitted && backupImagePath) await fsp.rename(backupImagePath, oldImagePath).catch(() => {});
        throw error;
      }
      return response.json({ package: {
        id: request.params.id,
        subcategory: normalizePatchSubcategory(metadata.subcategory),
        ...(metadata.imageExtension ? { imageExtension: metadata.imageExtension, imageUrl: `/api/v1/packages/${request.params.id}/image` } : {}),
      } });
    } catch (error) {
      if (error.code === "ENOENT" || error instanceof SyntaxError) return response.status(404).json({ error: "Archivo no encontrado." });
      next(error);
    } finally {
      if (request.file) await fsp.rm(request.file.path, { force: true }).catch(() => {});
    }
  });

  app.get("/api/v1/admin/package-targets", requirePackageManager, (_request, response) => {
    response.json({
      profiles: Object.entries(authProfiles)
        .map(([id, profile]) => ({ id, label: profile.label, paused: profile.paused }))
        .sort((left, right) => left.label.localeCompare(right.label)),
    });
  });

  app.get("/api/v1/admin/profiles", requireAdmin, (_request, response) => {
    response.json({
      profiles: Object.entries(authProfiles)
        .map(([id, profile]) => ({ id, label: profile.label, appName: profile.appName, ownerId: profile.ownerId, paused: profile.paused, packageCatalog: profile.packageCatalog, activeDevices: activeDeviceCount(id) }))
        .sort((left, right) => left.label.localeCompare(right.label)),
    });
  });

  app.put("/api/v1/admin/profiles/:id", requireAdmin, (request, response) => {
    const profileId = request.params.id.toLowerCase();
    if (!PROFILE_ID_PATTERN.test(profileId)) return response.status(400).json({ error: "El ID debe usar letras minúsculas, números, guion o guion bajo." });
    const previous = authProfiles[profileId];
    const body = request.body && typeof request.body === "object" ? request.body : {};
    const candidate = normalizeProfile({
      label: body.label,
      appName: body.appName,
      ownerId: body.ownerId,
      keyAuthSecret: body.secret || previous?.keyAuthSecret,
      paused: previous?.paused,
      packageCatalog: body.packageCatalog || previous?.packageCatalog || defaultPackageCatalog(profileId),
    });
    if (!candidate) return response.status(400).json({ error: "Completa nombre visible, App Name, Owner ID y secreto para crear un perfil." });
    const updated = { ...authProfiles, [profileId]: candidate };
    try {
      persistProfiles(updated);
      authProfiles = updated;
      return response.json({ profile: { id: profileId, label: candidate.label, appName: candidate.appName, ownerId: candidate.ownerId } });
    } catch {
      return response.status(500).json({ error: "No se pudo guardar el perfil cifrado." });
    }
  });

  app.patch("/api/v1/admin/profiles/:id", requireAdmin, (request, response) => {
    const profileId = request.params.id.toLowerCase();
    if (!PROFILE_ID_PATTERN.test(profileId)) return response.status(400).json({ error: "El ID debe usar letras minúsculas, números, guion o guion bajo." });
    const previous = authProfiles[profileId];
    if (!previous) return response.status(404).json({ error: "Perfil no encontrado." });
    if (typeof request.body?.paused !== "boolean") return response.status(400).json({ error: "Indica si el perfil debe quedar pausado." });
    const updated = { ...authProfiles, [profileId]: { ...previous, paused: request.body.paused } };
    try {
      persistProfiles(updated);
      authProfiles = updated;
      return response.json({ profile: { id: profileId, paused: request.body.paused } });
    } catch {
      return response.status(500).json({ error: "No se pudo guardar el cambio cifrado." });
    }
  });

  app.delete("/api/v1/admin/profiles/:id", requireAdmin, (request, response) => {
    const profileId = request.params.id.toLowerCase();
    if (!Object.hasOwn(authProfiles, profileId)) return response.status(404).json({ error: "Perfil no encontrado." });
    const updated = { ...authProfiles };
    delete updated[profileId];
    try {
      persistProfiles(updated);
      authProfiles = updated;
      return response.status(204).end();
    } catch {
      return response.status(500).json({ error: "No se pudo guardar el cambio cifrado." });
    }
  });

  app.post("/api/v1/admin/profiles/:id/banner", requireAdmin, uploadBanner.single("file"), async (request, response, next) => {
    const profileId = request.params.id.toLowerCase();
    if (!PROFILE_ID_PATTERN.test(profileId) || !Object.hasOwn(authProfiles, profileId)) {
      if (request.file) await fsp.rm(request.file.path, { force: true }).catch(() => {});
      return response.status(404).json({ error: "Perfil no encontrado." });
    }
    if (!request.file) return response.status(400).json({ error: "Selecciona un GIF." });

    try {
      const signature = await fsp.open(request.file.path, "r");
      const header = Buffer.alloc(6);
      const { bytesRead } = await signature.read(header, 0, header.length, 0);
      await signature.close();
      const validGif = bytesRead === 6 && (header.toString("ascii") === "GIF87a" || header.toString("ascii") === "GIF89a");
      if (!validGif) return response.status(415).json({ error: "El archivo no contiene una imagen GIF válida." });

      const destination = path.join(bannersDir, `${profileId}.gif`);
      const temporaryPath = `${destination}.${crypto.randomUUID()}.tmp`;
      await fsp.rename(request.file.path, temporaryPath);
      await fsp.rename(temporaryPath, destination);
      return response.status(201).json({ profileId, size: request.file.size });
    } catch (error) {
      next(error);
    } finally {
      await fsp.rm(request.file.path, { force: true }).catch(() => {});
    }
  });

  app.post("/api/v1/admin/profiles/:id/card-background", requireAdmin, uploadBanner.single("file"), async (request, response, next) => {
    const profileId = request.params.id.toLowerCase();
    if (!PROFILE_ID_PATTERN.test(profileId) || !Object.hasOwn(authProfiles, profileId)) {
      if (request.file) await fsp.rm(request.file.path, { force: true }).catch(() => {});
      return response.status(404).json({ error: "Perfil no encontrado." });
    }
    if (!request.file) return response.status(400).json({ error: "Selecciona un GIF." });

    try {
      const signature = await fsp.open(request.file.path, "r");
      const header = Buffer.alloc(6);
      const { bytesRead } = await signature.read(header, 0, header.length, 0);
      await signature.close();
      const validGif = bytesRead === 6 && (header.toString("ascii") === "GIF87a" || header.toString("ascii") === "GIF89a");
      if (!validGif) return response.status(415).json({ error: "El archivo no contiene una imagen GIF válida." });

      const destination = path.join(cardBackgroundsDir, `${profileId}.gif`);
      const temporaryPath = `${destination}.${crypto.randomUUID()}.tmp`;
      await fsp.rename(request.file.path, temporaryPath);
      await fsp.rename(temporaryPath, destination);
      return response.status(201).json({ profileId, size: request.file.size });
    } catch (error) {
      next(error);
    } finally {
      await fsp.rm(request.file.path, { force: true }).catch(() => {});
    }
  });

  app.post("/api/v1/admin/packages", requirePackageManager, uploadPackage, async (request, response, next) => {
    const packageFile = request.files?.file?.[0];
    const imageFile = request.files?.image?.[0];
    const cleanupUploads = async () => Promise.all(Object.values(request.files || {}).flat().map((file) => fsp.rm(file.path, { force: true }).catch(() => {})));
    if (!packageFile) {
      await cleanupUploads();
      return response.status(400).json({ error: "Selecciona un archivo .dm o .3105." });
    }
    const profileId = typeof request.body?.profileId === "string" ? request.body.profileId.trim().toLowerCase() : "";
    const requestedSubcategory = request.body?.subcategory;
    const subcategory = normalizePatchSubcategory(requestedSubcategory);
    if (!PROFILE_ID_PATTERN.test(profileId) || !Object.hasOwn(authProfiles, profileId)) {
      await cleanupUploads();
      return response.status(400).json({ error: "Selecciona un perfil existente para esta IPA." });
    }
    if (!PATCH_SUBCATEGORIES.has(requestedSubcategory) && requestedSubcategory !== "Visuals") {
      await cleanupUploads();
      return response.status(400).json({ error: "Selecciona Aim, Holos o Texturas como subcategoría." });
    }
    if (imageFile && imageFile.size > MAX_PACKAGE_IMAGE_BYTES) {
      await cleanupUploads();
      return response.status(413).json({ error: "La imagen no puede superar los 8 MB." });
    }
    let imageExtension = null;
    if (imageFile) {
      imageExtension = await detectPackageImageExtension(imageFile.path);
      if (!imageExtension) {
        await cleanupUploads();
        return response.status(415).json({ error: "La foto debe ser una imagen PNG, JPEG o WebP válida." });
      }
    }
    const id = crypto.randomUUID();
    const extension = path.extname(packageFile.originalname).toLowerCase();
    const name = safeDisplayName(request.body?.name, path.basename(packageFile.originalname, extension));
    const packagePath = path.join(packagesDir, `${id}${extension}`);
    const imagePath = imageExtension ? path.join(packagesDir, `${id}${imageExtension}`) : null;
    try {
      const sha256 = await sha256File(packageFile.path);
      await fsp.rename(packageFile.path, packagePath);
      if (imageFile && imagePath) await fsp.rename(imageFile.path, imagePath);
      const metadata = {
        name,
        originalName: safeDisplayName(packageFile.originalname, `${id}${extension}`),
        extension,
        sha256,
        uploadedAt: new Date().toISOString(),
        profileId,
        subcategory,
        ...(imageExtension ? { imageExtension } : {}),
      };
      await fsp.writeFile(path.join(packagesDir, `${id}.json`), JSON.stringify(metadata), { flag: "wx" });
      return response.status(201).json({
        package: { ...metadata, id, size: packageFile.size, ...(imageExtension ? { imageUrl: `/api/v1/packages/${id}/image` } : {}) },
      });
    } catch (error) {
      await Promise.all([
        fsp.rm(packagePath, { force: true }),
        ...(imagePath ? [fsp.rm(imagePath, { force: true })] : []),
        fsp.rm(path.join(packagesDir, `${id}.json`), { force: true }),
      ]);
      next(error);
    } finally {
      await cleanupUploads();
    }
  });

  app.delete("/api/v1/admin/packages/:id", requirePackageManager, async (request, response, next) => {
    if (!PACKAGE_ID_PATTERN.test(request.params.id)) return response.status(404).json({ error: "Archivo no encontrado." });
    try {
      const metadataPath = path.join(packagesDir, `${request.params.id}.json`);
      const metadata = JSON.parse(await fsp.readFile(metadataPath, "utf8"));
      await Promise.all([
        fsp.rm(path.join(packagesDir, `${request.params.id}${metadata.extension}`), { force: true }),
        ...(PACKAGE_IMAGE_EXTENSIONS.has(metadata.imageExtension)
          ? [fsp.rm(path.join(packagesDir, `${request.params.id}${metadata.imageExtension}`), { force: true })]
          : []),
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
      const isFileSizeLimit = error.code === "LIMIT_FILE_SIZE" || error.code === "LIMIT_PACKAGE_IMAGE_SIZE";
      const status = isFileSizeLimit ? 413 : 400;
      const message = error.code === "LIMIT_PACKAGE_IMAGE_SIZE" || error.field === "image"
        ? "La imagen no puede superar los 8 MB."
        : status === 413 ? "El archivo supera el límite de 512 MB." : "No se pudo procesar la subida.";
      return response.status(status).json({ error: message });
    }
    if (error.message === "Only .dm and .3105 files are accepted") {
      return response.status(415).json({ error: "Solo se aceptan archivos .dm y .3105." });
    }
    if (error.message === "Only .jpg, .jpeg, .png and .webp images are accepted") {
      return response.status(415).json({ error: "La foto debe ser PNG, JPEG o WebP." });
    }
    console.error("request failed:", error.message);
    return response.status(500).json({ error: "Error interno del servidor." });
  });

  return app;
}