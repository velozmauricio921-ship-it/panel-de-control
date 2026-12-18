const tokenField = document.querySelector("#admin-token");
const statusLine = document.querySelector("#status");
const profileForm = document.querySelector("#profile-form");
const profileList = document.querySelector("#profiles");
const profileIdField = document.querySelector("#profile-id");
const profileSecretField = document.querySelector("#keyauth-secret");
const profileSecretHint = document.querySelector("#profile-secret-hint");
const cancelProfileEdit = document.querySelector("#cancel-profile-edit");
const profileSection = document.querySelector("#profile-management");
let editingProfileId = null;
let currentRole = null;

function setStatus(message, bad = false) {
  statusLine.textContent = message;
  statusLine.dataset.error = bad ? "true" : "false";
}

function headers() {
  return { Authorization: `Bearer ${tokenField.value}` };
}

function sizeText(bytes) {
  return new Intl.NumberFormat("es", { style: "unit", unit: "megabyte", maximumFractionDigits: 1 }).format(bytes / 1_000_000);
}

async function loadPackages(catalog) {
  const list = document.querySelector(`#packages-${catalog}`);
  const response = await fetch(`/api/v1/admin/packages?catalog=${encodeURIComponent(catalog)}`, { headers: headers() });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "No se pudo cargar la lista.");
  list.replaceChildren();
  for (const item of result.packages) {
    const row = document.createElement("li");
    const details = document.createElement("div");
    const name = document.createElement("strong");
    const meta = document.createElement("span");
    const remove = document.createElement("button");
    name.textContent = item.name;
    meta.textContent = `${item.originalName} · ${item.subcategory || "Aim"} · ${sizeText(item.size)}`;
    remove.type = "button";
    remove.className = "remove";
    remove.textContent = "Eliminar";
    remove.addEventListener("click", async () => {
      if (!window.confirm(`¿Eliminar ${item.name}?`)) return;
      const deletion = await fetch(`/api/v1/admin/packages/${encodeURIComponent(item.id)}`, { method: "DELETE", headers: headers() });
      if (!deletion.ok) return setStatus("No se pudo eliminar el archivo.", true);
      setStatus("Archivo eliminado.");
      await loadPackages(catalog);
    });
    details.append(name, meta);
    row.append(details, remove);
    list.append(row);
  }
  if (!result.packages.length) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "Todavía no hay archivos.";
    list.append(empty);
  }
}

async function loadProfiles() {
  const response = await fetch("/api/v1/admin/profiles", { headers: headers() });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "No se pudieron cargar los perfiles.");
  profileList.replaceChildren();
  for (const profile of result.profiles) {
    const row = document.createElement("li");
    const details = document.createElement("div");
    const label = document.createElement("strong");
    const meta = document.createElement("span");
    const state = document.createElement("span");
    const actions = document.createElement("div");
    const edit = document.createElement("button");
    const toggle = document.createElement("button");
    const remove = document.createElement("button");
    label.textContent = profile.label;
    const activeDevices = Number.isInteger(profile.activeDevices) ? profile.activeDevices : 0;
    const activeLabel = activeDevices === 1 ? "dispositivo activo" : "dispositivos activos";
    meta.textContent = `${profile.id} · ${profile.appName} · Versión ${profile.packageCatalog === "high" ? "alta" : "baja"} · ${activeDevices} ${activeLabel} (5 min)`;
    state.className = profile.paused ? "profile-status paused" : "profile-status";
    state.textContent = profile.paused ? "Pausado" : "Activo";
    actions.className = "profile-actions";
    edit.type = "button";
    edit.className = "quiet";
    edit.textContent = "Editar";
    edit.addEventListener("click", () => {
      editingProfileId = profile.id;
      profileIdField.value = profile.id;
      profileIdField.readOnly = true;
      profileForm.elements.label.value = profile.label;
      profileForm.elements.appName.value = profile.appName;
      profileForm.elements.ownerId.value = profile.ownerId;
      profileForm.elements.packageCatalog.value = profile.packageCatalog;
      profileSecretField.value = "";
      profileSecretField.required = false;
      profileSecretHint.hidden = false;
      cancelProfileEdit.hidden = false;
      profileIdField.focus();
    });
    toggle.type = "button";
    toggle.className = "quiet";
    toggle.textContent = profile.paused ? "Reactivar" : "Pausar";
    toggle.addEventListener("click", async () => {
      const paused = !profile.paused;
      const verb = paused ? "Pausar" : "Reactivar";
      if (!window.confirm(`¿${verb} el perfil ${profile.label}? ${paused ? "Las apps perderán acceso, pero los datos del perfil se conservarán." : "Las apps podrán volver a autenticar."}`)) return;
      try {
        const response = await fetch(`/api/v1/admin/profiles/${encodeURIComponent(profile.id)}`, {
          method: "PATCH",
          headers: { ...headers(), "Content-Type": "application/json" },
          body: JSON.stringify({ paused }),
        });
        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(result.error || `No se pudo ${verb.toLowerCase()} el perfil.`);
        setStatus(paused ? "Perfil pausado. Sus datos se conservaron." : "Perfil reactivado.");
        await loadProfiles();
      } catch (error) {
        setStatus(error.message, true);
      }
    });
    remove.type = "button";
    remove.className = "remove";
    remove.textContent = "Eliminar";
    remove.addEventListener("click", async () => {
      if (!window.confirm(`¿Eliminar el perfil ${profile.label}? Las IPAs configuradas con él dejarán de autenticar.`)) return;
      const deletion = await fetch(`/api/v1/admin/profiles/${encodeURIComponent(profile.id)}`, { method: "DELETE", headers: headers() });
      if (!deletion.ok) return setStatus("No se pudo eliminar el perfil.", true);
      if (editingProfileId === profile.id) resetProfileForm();
      setStatus("Perfil eliminado.");
      await loadProfiles();
    });
    details.append(label, meta, state);
    actions.append(edit, toggle, remove);
    row.append(details, actions);
    profileList.append(row);
  }
  if (!result.profiles.length) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "Todavía no hay perfiles.";
    profileList.append(empty);
  }
}

async function loadAdminData() {
  const response = await fetch("/api/v1/admin/session", { headers: headers() });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "Token de acceso inválido.");
  if (result.role !== "owner" && result.role !== "patch-manager") throw new Error("Rol de acceso no reconocido.");
  currentRole = result.role;
  profileSection.hidden = currentRole !== "owner";
  if (currentRole !== "owner") {
    profileList.replaceChildren();
    resetProfileForm();
  }
  const requests = [loadPackages("high"), loadPackages("low")];
  if (currentRole === "owner") requests.push(loadProfiles());
  await Promise.all(requests);
}

function resetProfileForm() {
  editingProfileId = null;
  profileForm.reset();
  profileIdField.readOnly = false;
  profileSecretField.required = true;
  profileSecretHint.hidden = true;
  cancelProfileEdit.hidden = true;
}

document.querySelector("#connect").addEventListener("click", async () => {
  try {
    await loadAdminData();
    setStatus(currentRole === "owner" ? "Conectado como propietario." : "Conectado: acceso a paquetes.");
  } catch (error) {
    setStatus(error.message, true);
  }
});

document.querySelector("#refresh").addEventListener("click", async () => {
  try {
    await loadAdminData();
    setStatus("Lista actualizada.");
  } catch (error) {
    setStatus(error.message, true);
  }
});

for (const form of document.querySelectorAll(".upload-form")) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const catalog = form.dataset.catalog;
    const submit = form.querySelector("button[type=submit]");
    submit.disabled = true;
    try {
      const data = new FormData(form);
      data.set("packageCatalog", catalog);
      const response = await fetch("/api/v1/admin/packages", { method: "POST", headers: headers(), body: data });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.error || "No se pudo subir el archivo.");
      form.reset();
      setStatus(`Archivo publicado en versión ${catalog === "high" ? "alta" : "baja"}.`);
      await loadPackages(catalog);
    } catch (error) {
      setStatus(error.message, true);
    } finally {
      submit.disabled = false;
    }
  });
}

cancelProfileEdit.addEventListener("click", resetProfileForm);

profileForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = profileForm.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    const profileId = editingProfileId || profileIdField.value.trim().toLowerCase();
    const response = await fetch(`/api/v1/admin/profiles/${encodeURIComponent(profileId)}`, {
      method: "PUT",
      headers: { ...headers(), "Content-Type": "application/json" },
      body: JSON.stringify({
        label: profileForm.elements.label.value,
        appName: profileForm.elements.appName.value,
        ownerId: profileForm.elements.ownerId.value,
        packageCatalog: profileForm.elements.packageCatalog.value,
        secret: profileSecretField.value,
      }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "No se pudo guardar el perfil.");
    resetProfileForm();
    setStatus("Perfil guardado. Usa su ID al generar la IPA correspondiente.");
    await loadProfiles();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

setInterval(() => {
  if (currentRole !== "owner" || profileSection.hidden || document.visibilityState !== "visible") return;
  loadProfiles().catch((error) => setStatus(error.message, true));
}, 30_000);