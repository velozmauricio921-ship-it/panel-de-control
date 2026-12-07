const tokenField = document.querySelector("#admin-token");
const statusLine = document.querySelector("#status");
const list = document.querySelector("#packages");
const form = document.querySelector("#upload-form");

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

async function loadPackages() {
  const response = await fetch("/api/v1/admin/packages", { headers: headers() });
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
    meta.textContent = `${item.originalName} · ${sizeText(item.size)}`;
    remove.type = "button";
    remove.className = "remove";
    remove.textContent = "Eliminar";
    remove.addEventListener("click", async () => {
      if (!window.confirm(`¿Eliminar ${item.name}?`)) return;
      const deletion = await fetch(`/api/v1/admin/packages/${encodeURIComponent(item.id)}`, { method: "DELETE", headers: headers() });
      if (!deletion.ok) return setStatus("No se pudo eliminar el archivo.", true);
      setStatus("Archivo eliminado.");
      await loadPackages();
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

document.querySelector("#connect").addEventListener("click", async () => {
  try {
    await loadPackages();
    setStatus("Conectado.");
  } catch (error) {
    setStatus(error.message, true);
  }
});

document.querySelector("#refresh").addEventListener("click", async () => {
  try {
    await loadPackages();
    setStatus("Lista actualizada.");
  } catch (error) {
    setStatus(error.message, true);
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = form.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    const data = new FormData(form);
    const response = await fetch("/api/v1/admin/packages", { method: "POST", headers: headers(), body: data });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || "No se pudo subir el archivo.");
    form.reset();
    setStatus("Archivo publicado.");
    await loadPackages();
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    submit.disabled = false;
  }
});