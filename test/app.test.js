import assert from "node:assert/strict";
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
const authTokenSecret = "test-auth-token-secret-at-least-thirty-two-characters";
const deviceID = "device-test";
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
    authTokenSecret,
    dataDir,
    fetchImpl: async (url, options) => {
      keyAuthCalls.push({ url: String(url), body: options.body.toString() });
      const init = new URLSearchParams(options.body).get("type") === "init";
      return Response.json(init
        ? { success: true, sessionid: `session-${new URLSearchParams(options.body).get("name")}` }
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
    assert.equal(result.expiresIn, 900);
    assert.equal(typeof result.accessToken, "string");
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
});

test("unknown authentication profiles are rejected", async () => {
  const response = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ profileId: "unconfigured", license: "license-test", hwid: deviceID }),
  });
  assert.equal(response.status, 400);
  assert.equal(keyAuthCalls.length, 4);
});

test("admin manages profiles while KeyAuth secrets remain encrypted and hidden", async () => {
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
  assert.equal(keyAuthCalls.length, 6);
  assert.equal(new URLSearchParams(keyAuthCalls[4].body).get("secret"), newProfileSecret);

  const removed = await fetch(`${baseURL}/api/v1/admin/profiles/gian`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(removed.status, 204);
  const invalidated = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${(await validation.json()).accessToken}`, "x-device-id": deviceID },
  });
  assert.equal(invalidated.status, 401);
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

test("only admin can upload and remove supported package files", async () => {
  const form = new FormData();
  form.append("name", "Prueba segura");
  form.append("file", new Blob(["patch-data"]), "demo.dm");
  const denied = await fetch(`${baseURL}/api/v1/admin/packages`, { method: "POST", body: form });
  assert.equal(denied.status, 401);

  const uploadForm = new FormData();
  uploadForm.append("name", "Prueba segura");
  uploadForm.append("file", new Blob(["patch-data"]), "demo.dm");
  const uploaded = await fetch(`${baseURL}/api/v1/admin/packages`, {
    method: "POST",
    headers: { authorization: `Bearer ${adminToken}` },
    body: uploadForm,
  });
  assert.equal(uploaded.status, 201);
  const { package: item } = await uploaded.json();
  assert.equal(item.name, "Prueba segura");
  assert.equal(item.extension, ".dm");
  assert.equal(item.sha256, "50d39ba6ed2bd5b854b405fcc2189e9f5f9fbe637f107a7cf31408207d5f6499");

  const listing = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal((await listing.json()).packages.length, 1);
  const sharedListing = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dariel}`, "x-device-id": deviceID },
  });
  assert.equal((await sharedListing.json()).packages.length, 1);
  const download = await fetch(`${baseURL}/api/v1/packages/${item.id}/download`, {
    headers: { authorization: `Bearer ${globalThis.accessTokens.dm}`, "x-device-id": deviceID },
  });
  assert.equal(download.status, 200);
  assert.equal(await download.text(), "patch-data");

  const deleted = await fetch(`${baseURL}/api/v1/admin/packages/${item.id}`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(deleted.status, 204);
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