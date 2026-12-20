const tokenField = document.querySelector("#admin-token");
const statusLine = document.querySelector("#status");
const profileForm = document.querySelector("#profile-form");
const profileList = document.querySelector("#profiles");
const profileIdField = document.querySelector("#profile-id");
const profileSecretField = document.querySelector("#keyauth-secret");
const profileSecretHint = document.querySelector("#profile-secret-hint");
const cancelProfileEdit = document.querySelector("#cancel-profile-edit");
const profileSection = document.querySelector("#profile-management");
const bannerSection = document.querySelector("#banner-management");
const packageForm = document.querySelector("#package-upload-form");
const packageProfile = document.querySelector("#package-profile");
const packageSubcategory = document.querySelector("#package-subcategory");
const packageImageField = document.querySelector("#package-image-field");
const packageImage = document.querySelector("#package-image");
const packageList = document.querySelector("#packages");
const bannerForm = document.querySelector("#banner-form");
const bannerProfile = document.querySelector("#banner-profile");
const cardBackgroundForm = document.querySelector("#card-background-form");
const cardBackgroundProfile = document.querySelector("#card-background-profile");
let editingProfileId = null;
let currentRole = null;

function updatePackageImageRequirement() {
  packageImageField.hidden = false;
  packageImage.required = false;
}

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

async function loadPackages(profileId) {
  packageList.replaceChildren();
  if (!profileId) return;
  const response = await fetch(`/api/v1/admin/packages?profileId=${encodeURIComponent(profileId)}`, { headers: headers() });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "No se pudo cargar la lista.");
  packageList.replaceChildren();
  for (const item of result.packages) {
    const row = document.createElement("li");
    const details = document.createElement("div");
    const name = document.createElement("strong");
    const meta = document.createElement("span");
    const actions = document.createElement("div");
    const download = document.createElement("button");
    const editCategory = document.createElement("button");
    const categoryEditor = document.createElement("div");
    const categorySelect = document.createElement("select");
    const currentImage = document.createElement("span");
    const imageInput = document.createElement("input");
    const removeImageLabel = document.createElement("label");
    const removeImageCheckbox = document.createElement("input");
    const saveCategory = document.createElement("button");
    const cancelCategory = document.createElement("button");
    const remove = document.createElement("button");
    name.textContent = item.name;
    meta.textContent = `${item.originalName} · ${item.subcategory || "Aim"} · ${sizeText(item.size)}`;
    actions.className = "package-actions";
    download.type = "button";
    download.className = "quiet";
    download.textContent = "Descargar";
    download.addEventListener("click", async () => {
      download.disabled = true;
      try {
        const fileResponse = await fetch(`/api/v1/admin/packages/${encodeURIComponent(item.id)}/download`, { headers: headers() });
        if (!fileResponse.ok) {
          const error = await fileResponse.json().catch(() => ({}));
          throw new Error(error.error || "No se pudo descargar el archivo.");
        }
        const objectURL = URL.createObjectURL(await fileResponse.blob());
        const link = document.createElement("a");
        link.href = objectURL;
        link.download = item.originalName || `${item.id}${item.extension}`;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
        setStatus(`Descarga iniciada: ${item.originalName}.`);
      } catch (error) {
        setStatus(error.message, true);
      } finally {
        download.disabled = false;
      }
    });
    editCategory.type = "button";
    editCategory.className = "quiet";
    editCategory.textContent = "Editar paquete";
    categoryEditor.className = "package-category-editor";
    categoryEditor.hidden = true;
    categorySelect.setAttribute("aria-label", `Clasificación de ${item.name}`);
    for (const category of ["Aim", "Holos", "Texturas"]) {
      categorySelect.add(new Option(category, category));
    }
    categorySelect.value = item.subcategory || "Aim";
    currentImage.textContent = item.imageExtension ? `Imagen actual: ${item.imageExtension}` : "Sin imagen asociada.";
    imageInput.type = "file";
    imageInput.accept = "image/png,image/jpeg,image/webp";
    imageInput.setAttribute("aria-label", `Cambiar imagen de ${item.name}`);
    removeImageCheckbox.type = "checkbox";
    removeImageCheckbox.name = "removeImage";
    removeImageLabel.className = "remove-package-image";
    removeImageLabel.append(removeImageCheckbox, document.createTextNode("Quitar imagen actual"));
    removeImageCheckbox.addEventListener("change", () => {
      imageInput.disabled = removeImageCheckbox.checked;
      if (removeImageCheckbox.checked) imageInput.value = "";
    });
    saveCategory.type = "button";
    saveCategory.textContent = "Guardar";
    cancelCategory.type = "button";
    cancelCategory.className = "quiet";
    cancelCategory.textContent = "Cancelar";
    editCategory.addEventListener("click", () => {
      categorySelect.value = item.subcategory || "Aim";
      currentImage.textContent = item.imageExtension ? `Imagen actual: ${item.imageExtension}` : "Sin imagen asociada.";
      imageInput.value = "";
      imageInput.disabled = false;
      removeImageCheckbox.checked = false;
      categoryEditor.hidden = false;
      editCategory.hidden = true;
      categorySelect.focus();
    });
    cancelCategory.addEventListener("click", () => {
      imageInput.value = "";
      imageInput.disabled = false;
      removeImageCheckbox.checked = false;
      categoryEditor.hidden = true;
      editCategory.hidden = false;
    });
    saveCategory.addEventListener("click", async () => {
      saveCategory.disabled = true;
      try {
        const form = new FormData();
        form.append("subcategory", categorySelect.value);
        if (imageInput.files[0]) form.append("image", imageInput.files[0]);
        if (removeImageCheckbox.checked) form.append("removeImage", "true");
        const update = await fetch(`/api/v1/admin/packages/${encodeURIComponent(item.id)}`, {
          method: "PATCH",
          headers: headers(),
          body: form,
        });
        const result = await update.json().catch(() => ({}));
        if (!update.ok) throw new Error(result.error || "No se pudo cambiar la clasificación.");
        setStatus(`${item.name} actualizado. Clasificación: ${result.package.subcategory}.`);
        await loadPackages(profileId);
      } catch (error) {
        setStatus(error.message, true);
      } finally {
        saveCategory.disabled = false;
      }
    });
    categoryEditor.append(currentImage, categorySelect, imageInput, removeImageLabel, saveCategory, cancelCategory);
    remove.type = "button";
    remove.className = "remove";
    remove.textContent = "Eliminar";
    remove.addEventListener("click", async () => {
      if (!window.confirm(`¿Eliminar ${item.name}?`)) return;
      const deletion = await fetch(`/api/v1/admin/packages/${encodeURIComponent(item.id)}`, { method: "DELETE", headers: headers() });
      if (!deletion.ok) return setStatus("No se pudo eliminar el archivo.", true);
      setStatus("Archivo eliminado.");
      await loadPackages(profileId);
    });
    if (currentRole === "owner") actions.append(download);
    actions.append(editCategory, categoryEditor, remove);
    details.append(name, meta);
    row.append(details, actions);
    packageList.append(row);
  }
  if (!result.packages.length) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "Todavía no hay archivos.";
    packageList.append(empty);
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
    meta.textContent = `${profile.id} · ${profile.appName} · ${activeDevices} ${activeLabel} (5 min)`;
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
      await loadPackageTargets();
      await loadPackages(packageProfile.value);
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
  bannerSection.hidden = currentRole !== "owner";
  if (currentRole !== "owner") {
    profileList.replaceChildren();
    resetProfileForm();
  }
  await loadPackageTargets();
  await loadPackages(packageProfile.value);
  if (currentRole === "owner") await loadProfiles();
}

async function loadPackageTargets() {
  const response = await fetch("/api/v1/admin/package-targets", { headers: headers() });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "No se pudieron cargar los IDs de IPA.");
  for (const [select, placeholder] of [
    [packageProfile, "Selecciona un ID de IPA"],
    [bannerProfile, "Selecciona un ID de IPA"],
    [cardBackgroundProfile, "Selecciona un ID de IPA"],
  ]) {
    const previous = select.value;
    select.replaceChildren(new Option(placeholder, ""));
    for (const profile of result.profiles) {
      const option = new Option(`${profile.label} (${profile.id})${profile.paused ? " · pausado" : ""}`, profile.id);
      select.add(option);
    }
    if (result.profiles.some((profile) => profile.id === previous)) select.value = previous;
  }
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

packageProfile.addEventListener("change", () => {
  loadPackages(packageProfile.value).catch((error) => setStatus(error.message, true));
});

packageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = packageForm.querySelector("button[type=submit]");
  const profileId = packageProfile.value;
  submit.disabled = true;
  try {
    const response = await fetch("/api/v1/admin/packages", {
      method: "POST",
      headers: headers(),
      body: new FormData(packageForm),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "No se pudo subir el archivo.");
    packageForm.reset();
    updatePackageImageRequirement();
    packageProfile.value = profileId;
    setStatus(`Paquete publicado para ${profileId}.`);
    await loadPackages(profileId);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

packageSubcategory.addEventListener("change", updatePackageImageRequirement);
updatePackageImageRequirement();

bannerForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = bannerForm.querySelector("button[type=submit]");
  const profileId = bannerProfile.value;
  submit.disabled = true;
  try {
    const response = await fetch(`/api/v1/admin/profiles/${encodeURIComponent(profileId)}/banner`, {
      method: "POST",
      headers: headers(),
      body: new FormData(bannerForm),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "No se pudo reemplazar el GIF.");
    bannerForm.reset();
    bannerProfile.value = profileId;
    setStatus(`GIF actualizado para ${profileId}.`);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

cardBackgroundForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = cardBackgroundForm.querySelector("button[type=submit]");
  const profileId = cardBackgroundProfile.value;
  submit.disabled = true;
  try {
    const response = await fetch(`/api/v1/admin/profiles/${encodeURIComponent(profileId)}/card-background`, {
      method: "POST",
      headers: headers(),
      body: new FormData(cardBackgroundForm),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "No se pudo reemplazar el GIF de las tarjetas.");
    cardBackgroundForm.reset();
    cardBackgroundProfile.value = profileId;
    setStatus(`GIF de tarjetas actualizado para ${profileId}.`);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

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
        secret: profileSecretField.value,
      }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "No se pudo guardar el perfil.");
    resetProfileForm();
    setStatus("Perfil guardado. Usa su ID al generar la IPA correspondiente.");
    await loadProfiles();
    await loadPackageTargets();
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