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

before(async () => {
  dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "baij-store-api-"));
  keyAuthCalls = [];
  const app = createApp({
    appName: "BAIJ STORE",
    ownerId: "owner-test",
    keyAuthSecret: "secret-test-never-return-this",
    adminToken,
    authTokenSecret,
    dataDir,
    fetchImpl: async (url, options) => {
      keyAuthCalls.push({ url: String(url), body: options.body.toString() });
      const init = new URLSearchParams(options.body).get("type") === "init";
      return Response.json(init
        ? { success: true, sessionid: "session-test" }
        : { success: true, status: "valid", expiry: "2099-12-31", hwid: "device-test" });
    },
  });
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  baseURL = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  await fs.rm(dataDir, { recursive: true, force: true });
});

test("health is available without credentials", async () => {
  const response = await fetch(`${baseURL}/health`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true });
});

test("KeyAuth validates server-side and returns a short-lived access token", async () => {
  const response = await fetch(`${baseURL}/api/v1/auth/validate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ license: "license-test", hwid: deviceID }),
  });
  const result = await response.json();
  assert.equal(response.status, 200);
  assert.equal(result.success, true);
  assert.equal(result.expiresIn, 900);
  assert.equal(typeof result.accessToken, "string");
  assert.equal(JSON.stringify(result).includes("secret-test-never-return-this"), false);
  assert.equal(keyAuthCalls.length, 2);
  assert.equal(keyAuthCalls[0].url, "https://keyauth.win/api/1.2/");
  assert.equal(new URLSearchParams(keyAuthCalls[0].body).get("secret"), "secret-test-never-return-this");
  assert.equal(new URLSearchParams(keyAuthCalls[1].body).get("hwid"), "device-test");
  globalThis.accessToken = result.accessToken;
});

test("package list and downloads require a valid session", async () => {
  const denied = await fetch(`${baseURL}/api/v1/packages`);
  assert.equal(denied.status, 401);
  const wrongDevice = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessToken}`, "x-device-id": "different-device" },
  });
  assert.equal(wrongDevice.status, 401);
  const allowed = await fetch(`${baseURL}/api/v1/packages`, {
    headers: { authorization: `Bearer ${globalThis.accessToken}`, "x-device-id": deviceID },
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
    headers: { authorization: `Bearer ${globalThis.accessToken}`, "x-device-id": deviceID },
  });
  assert.equal((await listing.json()).packages.length, 1);
  const download = await fetch(`${baseURL}/api/v1/packages/${item.id}/download`, {
    headers: { authorization: `Bearer ${globalThis.accessToken}`, "x-device-id": deviceID },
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