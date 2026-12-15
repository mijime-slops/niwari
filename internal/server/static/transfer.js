// Niwari transfer screen. Every operation goes through the existing
// /niwari/transfer API: GET for the list and downloads, raw PUT for uploads,
// DELETE for removal. The session's CSRF token comes from the shared meta
// tag, exactly as the other browser controllers do.
(() => {
  "use strict";

  const root = document.getElementById("transfer-app");
  if (!root) return;

  const api = root.dataset.api || "/niwari/transfer";
  const maxSize = Number(root.dataset.maxSize || 0);
  const canUpload = root.dataset.canUpload !== "false";
  const canDownload = root.dataset.canDownload !== "false";
  const canDelete = root.dataset.canDelete !== "false";
  const hasActions = canDownload || canDelete;
  const t = {
    loading: root.dataset.loading || "",
    empty: root.dataset.empty || "",
    failed: root.dataset.failed || "",
    tooLarge: root.dataset.tooLarge || "",
    download: root.dataset.download || "",
    downloadNamed: root.dataset.downloadNamed || "%s",
    deleteLabel: root.dataset.delete || "",
    deleteNamed: root.dataset.deleteNamed || "%s",
    deleteConfirm: root.dataset.deleteConfirm || "%s",
    uploading: root.dataset.uploading || "%s",
    uploaded: root.dataset.uploaded || "%s",
    uploadedMany: root.dataset.uploadedMany || "%s",
    deleted: root.dataset.deleted || "%s",
  };

  const dropzone = document.getElementById("transfer-drop");
  const fileInput = document.getElementById("transfer-file");
  const refreshButton = document.getElementById("transfer-refresh");
  const tbody = document.getElementById("transfer-files");
  const errorBox = document.getElementById("transfer-error");
  const statusBox = document.getElementById("transfer-status");
  const dialog = document.getElementById("transfer-delete-dialog");
  const deleteMessage = document.getElementById("transfer-delete-message");
  const deleteCancel = document.getElementById("transfer-delete-cancel");
  const deleteSubmit = document.getElementById("transfer-delete-submit");

  if (!refreshButton || !tbody || !errorBox || !statusBox) return;
  if (canUpload && (!dropzone || !fileInput)) return;

  const csrf = () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  };

  const format = (template, value) => template.replace("%s", value);

  const clearNotice = () => {
    errorBox.hidden = true;
    errorBox.textContent = "";
    statusBox.hidden = true;
    statusBox.textContent = "";
  };

  const showError = (message) => {
    statusBox.hidden = true;
    statusBox.textContent = "";
    errorBox.textContent = message || t.failed;
    errorBox.hidden = false;
  };

  const showStatus = (message) => {
    errorBox.hidden = true;
    errorBox.textContent = "";
    statusBox.textContent = message || "";
    statusBox.hidden = !message;
  };

  const requestJSON = async (url, options) => {
    const response = await fetch(url, Object.assign({ credentials: "same-origin" }, options));
    if (response.redirected && new URL(response.url, window.location.origin).pathname === "/niwari/login") {
      window.location.assign("/niwari/login");
      throw new Error(t.failed || "login required");
    }
    const raw = await response.text();
    let data = null;
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch (_) {
        data = null;
      }
    }
    if (!response.ok) {
      const message = data && data.error ? data.error : "HTTP " + response.status;
      throw new Error(message);
    }
    if (data === null) throw new Error(t.failed);
    return data;
  };

  const formatSize = (bytes) => {
    if (!Number.isFinite(bytes) || bytes < 1024) return Math.max(0, bytes || 0) + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let value = bytes;
    let unit = "B";
    for (const next of units) {
      value /= 1024;
      unit = next;
      if (value < 1024) break;
    }
    const digits = value >= 10 ? 1 : 2;
    return value.toFixed(digits).replace(/\.?0+$/, "") + " " + unit;
  };

  const pad = (value) => String(value).padStart(2, "0");
  const formatTime = (seconds) => {
    if (!seconds) return "—";
    const date = new Date(seconds * 1000);
    return (
      date.getFullYear() +
      "-" +
      pad(date.getMonth() + 1) +
      "-" +
      pad(date.getDate()) +
      " " +
      pad(date.getHours()) +
      ":" +
      pad(date.getMinutes())
    );
  };

  const icon = (id) => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#" + id);
    svg.appendChild(use);
    return svg;
  };

  const emptyRow = () => {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = hasActions ? 4 : 3;
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = t.empty;
    cell.appendChild(empty);
    row.appendChild(cell);
    return row;
  };

  const fileRow = (file) => {
    const row = document.createElement("tr");

    const nameCell = document.createElement("td");
    const identity = document.createElement("span");
    identity.className = "identity transfer-file";
    const mark = document.createElement("span");
    mark.className = "transfer-file-mark";
    mark.setAttribute("aria-hidden", "true");
    mark.appendChild(icon("i-file"));
    const name = document.createElement("span");
    name.className = "identity-name";
    name.textContent = file.name;
    identity.appendChild(mark);
    identity.appendChild(name);
    nameCell.appendChild(identity);

    const sizeCell = document.createElement("td");
    const size = document.createElement("span");
    size.className = "mono-sm";
    size.textContent = formatSize(file.size);
    sizeCell.appendChild(size);

    const modifiedCell = document.createElement("td");
    const modified = document.createElement("span");
    modified.className = "ts";
    modified.textContent = formatTime(file.modified_at);
    modifiedCell.appendChild(modified);

    row.appendChild(nameCell);
    row.appendChild(sizeCell);
    row.appendChild(modifiedCell);

    if (hasActions) {
      const actionsCell = document.createElement("td");
      actionsCell.className = "actions transfer-actions";

      if (canDownload) {
        const download = document.createElement("a");
        download.className = "act primary";
        download.href = api + "/" + encodeURIComponent(file.name);
        download.download = file.name;
        download.title = t.download;
        download.setAttribute("aria-label", format(t.downloadNamed, file.name));
        download.appendChild(icon("i-download"));
        const downloadLabel = document.createElement("span");
        downloadLabel.className = "btn-label";
        downloadLabel.textContent = t.download;
        download.appendChild(downloadLabel);
        actionsCell.appendChild(download);
      }

      if (canDelete) {
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "act danger";
        remove.title = t.deleteLabel;
        remove.setAttribute("aria-label", format(t.deleteNamed, file.name));
        remove.appendChild(icon("i-trash"));
        const removeLabel = document.createElement("span");
        removeLabel.className = "btn-label";
        removeLabel.textContent = t.deleteLabel;
        remove.appendChild(removeLabel);
        remove.addEventListener("click", () => deleteFile(file.name));
        actionsCell.appendChild(remove);
      }

      row.appendChild(actionsCell);
    }
    return row;
  };

  const renderFiles = (files) => {
    tbody.replaceChildren();
    if (!Array.isArray(files) || files.length === 0) {
      tbody.appendChild(emptyRow());
      return;
    }
    files.forEach((file) => tbody.appendChild(fileRow(file)));
  };

  let loadSeq = 0;
  let loaded = false;

  const loadFiles = async () => {
    const seq = ++loadSeq;
    refreshButton.disabled = true;
    try {
      const data = await requestJSON(api);
      if (seq !== loadSeq) return;
      renderFiles(data.files);
      loaded = true;
    } catch (error) {
      if (seq !== loadSeq) return;
      showError(error && error.message ? error.message : t.failed);
      if (!loaded) renderFiles([]);
    } finally {
      if (seq === loadSeq) refreshButton.disabled = false;
    }
  };

  let uploading = false;

  const uploadFiles = async (fileList) => {
    if (!canUpload) return;
    const files = Array.from(fileList || []);
    if (files.length === 0 || uploading) return;
    uploading = true;
    dropzone.setAttribute("aria-busy", "true");
    dropzone.classList.remove("dragging");
    fileInput.disabled = true;
    clearNotice();
    try {
      for (const file of files) {
        if (maxSize > 0 && file.size > maxSize) throw new Error(t.tooLarge || t.failed);
        showStatus(format(t.uploading, file.name));
        await requestJSON(api + "/" + encodeURIComponent(file.name), {
          method: "PUT",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-CSRF-Token": csrf(),
          },
          body: file,
        });
      }
      showStatus(files.length === 1 ? format(t.uploaded, files[0].name) : format(t.uploadedMany, files.length));
    } catch (error) {
      showError(error && error.message ? error.message : t.failed);
    } finally {
      uploading = false;
      dropzone.removeAttribute("aria-busy");
      fileInput.disabled = false;
      await loadFiles();
    }
  };

  let pendingDelete = null;

  const askDelete = (name) =>
    new Promise((resolve) => {
      const message = format(t.deleteConfirm, name);
      if (!dialog || !deleteMessage || !deleteCancel || !deleteSubmit || typeof dialog.showModal !== "function") {
        resolve(window.confirm(message));
        return;
      }
      if (dialog.open) return resolve(false);
      pendingDelete = { resolve };
      deleteMessage.textContent = message;
      dialog.returnValue = "";
      dialog.showModal();
      deleteCancel.focus();
    });

  const deleteFile = async (name) => {
    const confirmed = await askDelete(name);
    if (!confirmed) return;
    clearNotice();
    try {
      await requestJSON(api + "/" + encodeURIComponent(name), {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrf() },
      });
      showStatus(format(t.deleted, name));
    } catch (error) {
      showError(error && error.message ? error.message : t.failed);
    } finally {
      await loadFiles();
    }
  };

  if (dialog && deleteMessage && deleteCancel && deleteSubmit) {
    deleteCancel.addEventListener("click", () => dialog.close("cancel"));
    deleteSubmit.addEventListener("click", () => dialog.close("confirm"));
    dialog.addEventListener("close", () => {
      if (!pendingDelete) return;
      const resolve = pendingDelete.resolve;
      pendingDelete = null;
      resolve(dialog.returnValue === "confirm");
    });
  }

  if (canUpload && dropzone && fileInput) {
    dropzone.addEventListener("dragenter", (event) => {
      if (uploading) return;
      event.preventDefault();
      dropzone.classList.add("dragging");
    });
    dropzone.addEventListener("dragover", (event) => {
      if (uploading) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
      dropzone.classList.add("dragging");
    });
    dropzone.addEventListener("dragleave", (event) => {
      if (!dropzone.contains(event.relatedTarget)) dropzone.classList.remove("dragging");
    });
    dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      dropzone.classList.remove("dragging");
      if (event.dataTransfer) uploadFiles(event.dataTransfer.files);
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) uploadFiles(fileInput.files);
      fileInput.value = "";
    });
  }

  refreshButton.addEventListener("click", () => {
    clearNotice();
    loadFiles();
  });

  loadFiles();
})();
