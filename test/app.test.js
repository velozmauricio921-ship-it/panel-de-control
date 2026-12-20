import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { createApp } from "../src/app.js";

let server;
let baseURL;
let dataDir;
let keyAuthCalls;
const adminToken = "test-admin-token-with-sufficient-length";
const patchManagerToken = "test-patch-manager-token-with-sufficient-length";
const authTokenSecret = "test-auth-token-secret-at-least-thirty-two-characters";
const deviceID = "device-test";
const testPngImage = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
const authProfiles = {
  dm: { label: "DM", appName: "BAIJ STORE DM", ownerId: "owner-dm", keyAuthSecret: "secret-dm-never-return-this" },
  dariel: { label: "Dariel", appName: "BAIJ STORE Dariel", ownerId: "owner-dariel", keyAuthSecret: "secret-dariel-never-return-this" },
};

before(async () => {
  dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "baij-store-api-"));
  keyAuthCalls = [];
  const app = createApp({
    initialProfiles: authProfiles,
    profileEncryptionKey: "test-profile-encryption-key-with-at-least-thirty-two-characters",
    adminToken,
    patchManagerToken,
    authTokenSecret,
    dataDir,
    fetchImpl: async (url, options) => {
      const body = new URLSearchParams(options.body);
      keyAuthCalls.push({ url: String(url), body: options.body.toString() });
      const init = body.get("type") === "init";
      return Response.json(init
        ? { success: true, sessionid: `session-${body.get("name")}` }
        : body.get("key") === "expired-license"
          ? { success: false, status: "expired", message: "License expired" }
          : { success: true, status: "valid", expiry: "2099-12-31", hwid: deviceID });
    },
  });
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  baseURL = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  await fs.rm(dataDir, { recursive: true, force: true });
});

test("health is available without credentials", async () => {
  const response = await fetch(`${baseURL}/health`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true });
});

test("patch manager can manage patches but cannot view or change profiles", async () => {
  const ownerSession = await fetch(`${baseURL}/api/v1/admin/session`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.deepEqual(await ownerSession.json(), { role: "owner" });

  const limitedSession = await fetch(`${baseURL}/api/v1/admin/session`, {
    headers: { authorization: `Bearer ${patchManagerToken}` },
  });
  assert.deepEqual(await limitedSession.json(), { role: "patch-manager" });

  const packageList = await fetch(`${baseURL}/api/v1/admin/packages`, {
    headers: { authorization: `Bearer ${patchManagerToken}` },
  });
  assert.equal(packageList.status, 200);

  const profiles = await fetch(`${baseURL}/api/v1/admin/profiles`, {
    headers: { authorization: `Bearer ${patchManagerToken}` },
  });
  assert.equal(profiles.status, 403);
  for (const method of ["PUT", "PATCH", "DELETE"]) {
    const response = await fetch(`${baseURL}/api/v1/admin/profiles/dm`, {
      method,
      headers: { authorization: `Bearer ${patchManagerToken}`, "content-type": "application/json" },
      body: method === "DELETE" ? undefined : JSON.stringify({ paused: true }),
    });
    assert.equal(response.status, 403);
  }
});

test("each configured profile validates with its own KeyAuth credentials", async () => {
  globalThis.accessTokens = {};
  for (const [profileId, profile] of Object.entries(authProfiles)) {
    const response = await fetch(`${baseURL}/api/v1/auth/validate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ profileId, license: `license-${profileId}`, hwid: deviceID }),
    });
    const result = await response.json();
    assert.equal(response.status, 200);
    assert.equal(result.success, true);
    assert.equal(result.expiresIn, 90);
    assert.equal(typeof result.accessToken, "string");
    const tokenBody = JSON.parse(Buffer.from(result.accessToken.split(".")[0], "base64url").toString("utf8"));
    assert.equal(tokenBody.tokenVersion, 2);
    assert.equal(JSON.stringify(result).includes(profile.keyAuthSecret), false);
    globalThis.accessTokens[profileId] = result.accessToken;
  }
  assert.equal(keyAuthCalls.length, 4);
  assert.equal(keyAuthCalls[0].url, "https://keyauth.win/api/1.2/");
  for (let profileIndex = 0; profileIndex < 2; profileIndex++) {
    const profile = Object.values(authProfiles)[profileIndex];
    const initBody = new URLSearchParams(keyAuthCalls[profileIndex * 2].body);
    const licenseBody = new URLSearchParams(keyAuthCalls[profileIndex * 2 + 1].body);
    assert.equal(initBody.get("name"), profile.appName);
    assert.equal(initBody.get("ownerid"), profile.ownerId);
    assert.equal(initBody.get("secret"), profile.keyAuthSecret);
    assert.equal(licenseBody.get("name"), profile.appName);
    assert.equal(licenseBody.get("ownerid"), profile.ownerId);
    assert.equal(licenseBody.get("hwid"), deviceID);
  }
  const activeProfilesResponse = await fetch(`${baseURL}/api/v1/admin/profiles`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
  const activeProfiles = (await activeProfilesResponse.json()).profiles;
  assert.equal(activeProfilesResponse.status, 200);
  for (const profileId of Object.keys(authProfiles)) {
    assert.equal(activeProfiles.find((profile) => profile.id === profileId).activeDevices, 1);
  }
});

test("unknown authentication profiles are rejected", async () => {
  const callsBefore = keyAuthCalls.length;
  const response = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "unconfigured", license: "license-test", hwid: deviceID }),
  });
  assert.equal(response.status, 401);
  assert.equal((await response.json()).status, "profile_unavailable");
  assert.equal(keyAuthCalls.length, callsBefore);
});

test("expired licenses return a definitive unauthorized response", async () => {
  const response = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "dm", license: "expired-license", hwid: deviceID }),
  });
  const result = await response.json();
  assert.equal(response.status, 401);
  assert.equal(result.success, false);
  assert.equal(result.status, "expired");
});

test("admin manages profiles while KeyAuth secrets remain encrypted and hidden", async () => {
  keyAuthCalls = [];
  const denied = await fetch(`${baseURL}/api/v1/admin/profiles`);
  assert.equal(denied.status, 401);

  const listed = await fetch(`${baseURL}/api/v1/admin/profiles`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
  const listBody = await listed.json();
  assert.equal(listed.status, 200);
  assert.deepEqual(listBody.profiles.map((profile) => profile.id).sort(), ["dariel", "dm"]);
  assert.equal(JSON.stringify(listBody).includes("secret-dm-never-return-this"), false);

  const newProfileSecret = "secret-gian-never-return-this";
  const saved = await fetch(`${baseURL}/api/v1/admin/profiles/gian`, {
    method: "PUT",
    headers: { authorization: `Bearer ${adminToken}`, "content-type": "application/json" },
    body: JSON.stringify({
      label: "Gian",
      appName: "BAIJ STORE Gian",
      ownerId: "owner-gian",
      secret: newProfileSecret,
    }),
  });
  assert.equal(saved.status, 200);
  assert.equal((await saved.json()).profile.id, "gian");
  const encryptedStore = await fs.readFile(path.join(dataDir, "auth-profiles.enc"), "utf8");
  assert.equal(encryptedStore.includes(newProfileSecret), false);

  const validation = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "gian", license: "license-gian", hwid: deviceID }),
  });
  assert.equal(validation.status, 200);
  const validationBody = await validation.json();
  assert.equal(keyAuthCalls.length, 2);
  assert.equal(new URLSearchParams(keyAuthCalls[0].body).get("secret"), newProfileSecret);

  const paused = await fetch(`${baseURL}/api/v1/admin/profiles/gian`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${adminToken}`, "content-type": "application/json" },
    body: JSON.stringify({ paused: true }),
  });
  assert.equal(paused.status, 200);
  assert.deepEqual(await paused.json(), { profile: { id: "gian", paused: true } });
  const pausedProfiles = await fetch(`${baseURL}/api/v1/admin/profiles`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal((await pausedProfiles.json()).profiles.find((profile) => profile.id === "gian").paused, true);
  const pausedLogin = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "gian", license: "license-gian", hwid: deviceID }),
  });
  assert.equal(pausedLogin.status, 401);
  assert.equal((await pausedLogin.json()).status, "profile_paused");
  assert.equal(keyAuthCalls.length, 2);
  const pausedToken = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${validationBody.accessToken}`, "x-device-id": deviceID },
  });
  assert.equal(pausedToken.status, 401);

  const reactivated = await fetch(`${baseURL}/api/v1/admin/profiles/gian`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${adminToken}`, "content-type": "application/json" },
    body: JSON.stringify({ paused: false }),
  });
  assert.equal(reactivated.status, 200);
  const reactivatedLogin = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "gian", license: "license-gian", hwid: deviceID }),
  });
  assert.equal(reactivatedLogin.status, 200);
  assert.equal(new URLSearchParams(keyAuthCalls.at(-2).body).get("secret"), newProfileSecret);

  const removed = await fetch(`${baseURL}/api/v1/admin/profiles/gian`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(removed.status, 204);
  const removedProfileLogin = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "gian", license: "license-gian", hwid: deviceID }),
  });
  assert.equal(removedProfileLogin.status, 401);
  assert.equal((await removedProfileLogin.json()).status, "profile_unavailable");
  const invalidated = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${validationBody.accessToken}`, "x-device-id": deviceID },
  });
  assert.equal(invalidated.status, 401);
});

test("license validation allows repeated polling from shared IPs", async () => {
  for (let attempt = 0; attempt < 200; attempt++) {
    const response = await fetch(`${baseURL}/api/v1/auth/validate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ profileId: "dm", license: `poll-license-${attempt}`, hwid: deviceID }),
    });
    assert.equal(response.status, 200);
  }
});

test("package list and downloads require a valid session", async () => {
  const denied = await fetch(`${baseURL}/api/v1/packages`);
  assert.equal(denied.status, 401);
  const wrongDevice = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": "different-device" },
  });
  assert.equal(wrongDevice.status, 401);
  const allowed = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(allowed.status, 200);
  assert.deepEqual(await allowed.json(), { packages: [] });
});

test("legacy 15-minute access tokens are rejected after the token version change", async () => {
  const body = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + 15 * 60,
    profileId: "dm",
    hwidHash: createHash("sha256").update(deviceID).digest("hex"),
  })).toString("base64url");
  const signature = createHmac("sha256", authTokenSecret).update(body).digest("base64url");
  const response = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${body}.${signature}`, "x-device-id": deviceID },
  });
  assert.equal(response.status, 401);
});

test("patch manager can upload and remove supported package files", async () => {
  const form = new FormData();
  form.append("name", "Prueba segura");
  form.append("file", new Blob(["patch-data"]), "demo.dm");
  const denied = await fetch(`${baseURL}/api/v1/admin/packages`, { method: "POST", body: form });
  assert.equal(denied.status, 401);

  const uploadForm = new FormData();
  uploadForm.append("name", "Prueba segura");
  uploadForm.append("profileId", "dm");
  uploadForm.append("subcategory", "Aim");
  uploadForm.append("file", new Blob(["patch-data"]), "demo.dm");
  uploadForm.append("image", new Blob([testPngImage], { type: "image/png" }), "preview.png");
  const uploaded = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: uploadForm,
  });
  assert.equal(uploaded.status, 201);
  const { package: item } = await uploaded.json();
  assert.equal(item.name, "Prueba segura");
  assert.equal(item.extension, ".dm");
  assert.equal(item.imageExtension, ".png");
  assert.equal(item.imageUrl, `/api/v1/packages/${item.id}/image`);
  assert.equal(item.sha256, "50d39ba6ed2bd5b854b405fcc2189e9f5f9fbe637f107a7cf31408207d5f6499");

  const deniedAdminDownload = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}/download`);
  assert.equal(deniedAdminDownload.status, 401);
  const deniedPackageManagerDownload = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}/download`, {
    headers: { authorization: `Bearer ${patchManagerToken}` },
  });
  assert.equal(deniedPackageManagerDownload.status, 403);
  const adminDownload = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}/download`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(adminDownload.status, 200);
  assert.match(adminDownload.headers.get("content-disposition"), /demo\.dm/);
  assert.equal(await adminDownload.text(), "patch-data");

  const deniedCategoryEdit = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ subcategory: "Holos" }),
  });
  assert.equal(deniedCategoryEdit.status, 401);
  const categoryEdit = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${patchManagerToken}`, "content-type": "application/json" },
    body: JSON.stringify({ subcategory: "Holos" }),
  });
  assert.equal(categoryEdit.status, 200);
  assert.equal((await categoryEdit.json()).package.subcategory, "Holos");
  const invalidCategoryEdit = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${patchManagerToken}`, "content-type": "application/json" },
    body: JSON.stringify({ subcategory: "Limpiar" }),
  });
  assert.equal(invalidCategoryEdit.status, 400);

  const listing = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  const listedPackages = (await listing.json()).packages;
  assert.equal(listedPackages.length, 1);
  assert.equal(listedPackages[0].imageUrl, `/api/v1/packages/${item.id}/image`);
  const otherProfileListing = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dariel}`, "x-device-id": deviceID },
  });
  assert.equal((await otherProfileListing.json()).packages.length, 0);
  const download = await fetch(`${baseURL}/api/v1/packages/${item.id}/download`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(download.status, 200);
  assert.equal(await download.text(), "patch-data");
  const imageDownload = await fetch(`${baseURL}/api/v1/packages/${item.id}/image`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(imageDownload.status, 200);
  assert.equal(imageDownload.headers.get("content-type"), "image/png");
  assert.deepEqual(Buffer.from(await imageDownload.arrayBuffer()), testPngImage);
  const replacementImageBytes = Buffer.concat([testPngImage, Buffer.from("replacement")]);
  const replacementImageForm = new FormData();
  replacementImageForm.append("image", new Blob([replacementImageBytes], { type: "image/png" }), "replacement.png");
  const imageEdit = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: replacementImageForm,
  });
  assert.equal(imageEdit.status, 200);
  assert.equal((await imageEdit.json()).package.subcategory, "Holos");
  const replacementDownload = await fetch(`${baseURL}/api/v1/packages/${item.id}/image`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.deepEqual(Buffer.from(await replacementDownload.arrayBuffer()), replacementImageBytes);
  const invalidImageEditForm = new FormData();
  invalidImageEditForm.append("image", new Blob(["not-an-image"]), "fake.png");
  const invalidImageEdit = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: invalidImageEditForm,
  });
  assert.equal(invalidImageEdit.status, 415);
  const removeImageEdit = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${patchManagerToken}`, "content-type": "application/json" },
    body: JSON.stringify({ removeImage: true }),
  });
  assert.equal(removeImageEdit.status, 200);
  assert.equal((await removeImageEdit.json()).package.imageExtension, undefined);
  const removedImageDownload = await fetch(`${baseURL}/api/v1/packages/${item.id}/image`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(removedImageDownload.status, 404);
  const crossProfileImage = await fetch(`${baseURL}/api/v1/packages/${item.id}/image`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dariel}`, "x-device-id": deviceID },
  });
  assert.equal(crossProfileImage.status, 404);
  const newProfile = await fetch(`${baseURL}/api/v1/admin/profiles/gian`, {
    method: "PUT",
    headers: { authorization: `Bearer ${adminToken}`, "content-type": "application/json" },
    body: JSON.stringify({ label: "Gian", appName: "BAIJ STORE Gian", ownerId: "owner-gian", secret: "secret-gian" }),
  });
  assert.equal(newProfile.status, 200);
  const lowValidation = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "gian", license: "license-gian", hwid: deviceID }),
  });
  assert.equal(lowValidation.status, 200);
  globalThis.accessTokens.gian = (await lowValidation.json()).accessToken;
  const crossProfileDownload = await fetch(`${baseURL}/api/v1/packages/${item.id}/download`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.gian}`, "x-device-id": deviceID },
  });
  assert.equal(crossProfileDownload.status, 404);

  const lowForm = new FormData();
  lowForm.append("name", "Gian exclusivo");
  lowForm.append("profileId", "gian");
  lowForm.append("subcategory", "Texturas");
  lowForm.append("file", new Blob(["low-patch-data"]), "demo-low.3105");
  lowForm.append("image", new Blob([testPngImage], { type: "image/png" }), "texture.png");
  const lowUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: lowForm,
  });
  assert.equal(lowUpload.status, 201);
  const { package: lowItem } = await lowUpload.json();
  assert.equal(lowItem.profileId, "gian");
  assert.equal(lowItem.subcategory, "Texturas");

  const legacyVisualsForm = new FormData();
  legacyVisualsForm.append("name", "Visual heredado");
  legacyVisualsForm.append("profileId", "gian");
  legacyVisualsForm.append("subcategory", "Visuals");
  legacyVisualsForm.append("file", new Blob(["legacy-visual-data"]), "legacy.3105");
  legacyVisualsForm.append("image", new Blob([testPngImage], { type: "image/png" }), "legacy.png");
  const legacyVisualsUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: legacyVisualsForm,
  });
  assert.equal(legacyVisualsUpload.status, 201);
  const { package: legacyVisualsItem } = await legacyVisualsUpload.json();
  assert.equal(legacyVisualsItem.subcategory, "Texturas");
  const lowListing = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.gian}`, "x-device-id": deviceID },
  });
  assert.equal((await lowListing.json()).packages.length, 2);
  const lowDownload = await fetch(`${baseURL}/api/v1/packages/${lowItem.id}/download`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.gian}`, "x-device-id": deviceID },
  });
  assert.equal(lowDownload.status, 200);
  assert.equal(await lowDownload.text(), "low-patch-data");

  const legacyID = "11111111-2222-4333-8444-555555555555";
  await fs.writeFile(path.join(dataDir, "packages", `${legacyID}.3105`), "legacy-low-data");
  await fs.writeFile(path.join(dataDir, "packages", `${legacyID}.json`), JSON.stringify({
    name: "Paquete legado",
    originalName: "legacy-low.3105",
    extension: ".3105",
    sha256: createHash("sha256").update("legacy-low-data").digest("hex"),
    packageCatalog: "low",
    subcategory: "Visuals",
  }));
  const legacyVisible = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.gian}`, "x-device-id": deviceID },
  });
  const legacyPackages = (await legacyVisible.json()).packages;
  assert.equal(legacyVisible.status, 200);
  assert.equal(legacyPackages.length, 3);
  assert.equal(legacyPackages.find((entry) => entry.id === legacyID).subcategory, "Texturas");
  const legacyHidden = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal((await legacyHidden.json()).packages.some((entry) => entry.id === legacyID), false);

  const holosForm = new FormData();
  holosForm.append("name", "Holo personalizado");
  holosForm.append("profileId", "dm");
  holosForm.append("subcategory", "Holos");
  holosForm.append("file", new Blob(["holo-patch-data"]), "demo-holo.dm");
  holosForm.append("image", new Blob([testPngImage], { type: "image/png" }), "holo.png");
  const holosUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: holosForm,
  });
  assert.equal(holosUpload.status, 201);
  const { package: holosItem } = await holosUpload.json();
  assert.equal(holosItem.subcategory, "Holos");
  assert.equal(holosItem.imageExtension, ".png");
  const dmListing = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  const dmPackages = (await dmListing.json()).packages;
  assert.equal(dmPackages.length, 2);
  assert.equal(dmPackages.find((item) => item.id === holosItem.id).subcategory, "Holos");

  const missingImageForm = new FormData();
  missingImageForm.append("name", "Holo sin foto");
  missingImageForm.append("profileId", "dm");
  missingImageForm.append("subcategory", "Holos");
  missingImageForm.append("file", new Blob(["holo-no-image"]), "no-image.dm");
  const missingImageUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: missingImageForm,
  });
  assert.equal(missingImageUpload.status, 201);
  const { package: missingImageItem } = await missingImageUpload.json();
  assert.equal(missingImageItem.subcategory, "Holos");
  assert.equal(missingImageItem.imageExtension, undefined);
  assert.equal(missingImageItem.imageUrl, undefined);
  const missingImageDownload = await fetch(`${baseURL}/api/v1/packages/${missingImageItem.id}/image`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(missingImageDownload.status, 404);

  const optionalTextureForm = new FormData();
  optionalTextureForm.append("name", "Textura sin foto");
  optionalTextureForm.append("profileId", "dm");
  optionalTextureForm.append("subcategory", "Texturas");
  optionalTextureForm.append("file", new Blob(["texture-no-image"]), "texture-no-image.dm");
  const optionalTextureUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: optionalTextureForm,
  });
  assert.equal(optionalTextureUpload.status, 201);
  const { package: optionalTextureItem } = await optionalTextureUpload.json();
  assert.equal(optionalTextureItem.subcategory, "Texturas");
  assert.equal(optionalTextureItem.imageExtension, undefined);

  const noPhotoCategoryEdit = await fetch(`${baseURL}/api/v1/admin/packages/${missingImageItem.id}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${patchManagerToken}`, "content-type": "application/json" },
    body: JSON.stringify({ subcategory: "Texturas" }),
  });
  assert.equal(noPhotoCategoryEdit.status, 200);
  assert.equal((await noPhotoCategoryEdit.json()).package.subcategory, "Texturas");

  const invalidImageForm = new FormData();
  invalidImageForm.append("name", "Textura con foto inválida");
  invalidImageForm.append("profileId", "dm");
  invalidImageForm.append("subcategory", "Texturas");
  invalidImageForm.append("file", new Blob(["texture-data"]), "texture.dm");
  invalidImageForm.append("image", new Blob(["not-an-image"]), "fake.png");
  const invalidImageUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: invalidImageForm,
  });
  assert.equal(invalidImageUpload.status, 415);
  const oversizedImageForm = new FormData();
  oversizedImageForm.append("name", "Imagen demasiado grande");
  oversizedImageForm.append("profileId", "dm");
  oversizedImageForm.append("subcategory", "Aim");
  oversizedImageForm.append("file", new Blob(["patch-data"]), "oversized.dm");
  oversizedImageForm.append("image", new Blob([Buffer.alloc(8 * 1024 * 1024 + 1)]), "oversized.png");
  const oversizedImageUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: oversizedImageForm,
  });
  assert.equal(oversizedImageUpload.status, 413);
  assert.match((await oversizedImageUpload.json()).error, /8 MB/);
  assert.deepEqual(await fs.readdir(path.join(dataDir, "uploads")), []);

  const invalidProfileForm = new FormData();
  invalidProfileForm.append("name", "Perfil inexistente");
  invalidProfileForm.append("profileId", "not-configured");
  invalidProfileForm.append("subcategory", "Aim");
  invalidProfileForm.append("file", new Blob(["dm-data"]), "demo.dm");
  const invalidProfileUpload = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: invalidProfileForm,
  });
  assert.equal(invalidProfileUpload.status, 400);

  const targetList = await fetch(`${baseURL}/api/v1/admin/package-targets`, {
    headers: { authorization: `Bearer ${patchManagerToken}` },
  });
  assert.equal(targetList.status, 200);
  const targets = await targetList.json();
  assert.deepEqual(targets.profiles.map((profile) => profile.id).sort(), ["dariel", "dm", "gian"]);
  assert.equal(JSON.stringify(targets).includes("ownerId"), false);

  const adminPackages = await fetch(`${baseURL}/api/v1/admin/packages?profileId=gian`, {
    headers: { authorization: `Bearer ${patchManagerToken}` },
  });
  assert.equal((await adminPackages.json()).packages.length, 3);
  const crossCatalogList = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal((await crossCatalogList.json()).packages.length, 4);

  for (const uploadedItem of [item, lowItem, legacyVisualsItem, holosItem, missingImageItem, optionalTextureItem, { id: legacyID }]) {
    const deleted = await fetch(`${baseURL}/api/v1/admin/packages/${uploadedItem.id}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${patchManagerToken}` },
    });
    assert.equal(deleted.status, 204);
  }
  await assert.rejects(fs.access(path.join(dataDir, "packages", `${item.id}.png`)), { code: "ENOENT" });
});

test("profile GIF uploads replace the previous banner and stay private", async () => {
  const denied = await fetch(`${baseURL}/api/v1/admin/profiles/dm/banner`, { method: "POST" });
  assert.equal(denied.status, 401);

  const uploadBanner = async (contents) => {
    const form = new FormData();
    form.append("file", new Blob([contents]), "banner.gif");
    return fetch(`${baseURL}/api/v1/admin/profiles/dm/banner`, {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: form,
    });
  };

  const first = Buffer.concat([Buffer.from("GIF89a"), Buffer.from("first-banner")]);
  const initialUpload = await uploadBanner(first);
  assert.equal(initialUpload.status, 201);
  const visible = await fetch(`${baseURL}/api/v1/packages/banner`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(visible.status, 200);
  assert.equal(visible.headers.get("content-type"), "image/gif");
  assert.deepEqual(Buffer.from(await visible.arrayBuffer()), first);

  const second = Buffer.concat([Buffer.from("GIF87a"), Buffer.from("replacement-banner")]);
  const replaced = await uploadBanner(second);
  assert.equal(replaced.status, 201);
  const updated = await fetch(`${baseURL}/api/v1/packages/banner`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.deepEqual(Buffer.from(await updated.arrayBuffer()), second);

  const otherProfile = await fetch(`${baseURL}/api/v1/packages/banner`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dariel}`, "x-device-id": deviceID },
  });
  assert.equal(otherProfile.status, 404);

  const cardGif = Buffer.concat([Buffer.from("GIF89a"), Buffer.from("card-background-one")]);
  const cardForm = new FormData();
  cardForm.append("file", new Blob([cardGif]), "cards.gif");
  const managerCardUpload = await fetch(`${baseURL}/api/v1/admin/profiles/dm/card-background`, {
    method: "POST",
    headers: { authorization: `Bearer ${patchManagerToken}` },
    body: cardForm,
  });
  assert.equal(managerCardUpload.status, 403);
  const cardUpload = await fetch(`${baseURL}/api/v1/admin/profiles/dm/card-background`, {
    method: "POST",
    headers: { authorization: `Bearer ${adminToken}` },
    body: cardForm,
  });
  assert.equal(cardUpload.status, 201);
  const cardDownload = await fetch(`${baseURL}/api/v1/packages/card-background`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(cardDownload.status, 200);
  assert.deepEqual(Buffer.from(await cardDownload.arrayBuffer()), cardGif);
  const cardHidden = await fetch(`${baseURL}/api/v1/packages/card-background`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dariel}`, "x-device-id": deviceID },
  });
  assert.equal(cardHidden.status, 404);
  const unchangedMainBanner = await fetch(`${baseURL}/api/v1/packages/banner`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.deepEqual(Buffer.from(await unchangedMainBanner.arrayBuffer()), second);

  const invalid = new FormData();
  invalid.append("file", new Blob(["not-a-gif"]), "banner.gif");
  const invalidUpload = await fetch(`${baseURL}/api/v1/admin/profiles/dm/banner`, {
    method: "POST",
    headers: { authorization: `Bearer ${adminToken}` },
    body: invalid,
  });
  assert.equal(invalidUpload.status, 415);
});

test("upload rejects extensions outside the patch formats", async () => {
  const form = new FormData();
  form.append("file", new Blob(["nope"]), "malware.exe");
  const response = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${adminToken}` },
    body: form,
  });
  assert.equal(response.status, 415);
});