// Destructive row actions ask before submitting. Instance deletion uses the
// browser confirm; account deletion opens a dialog that requires typing the
// username, so a stray click cannot remove an account.
(() => {
  const dialog = document.getElementById("confirm-delete-user");
  const input = dialog ? dialog.querySelector("#confirm-delete-username") : null;
  const submit = dialog ? dialog.querySelector("#confirm-delete-submit") : null;
  const message = dialog ? dialog.querySelector("#confirm-delete-message") : null;
  let pendingForm = null;

  const openAccountConfirm = (form, username) => {
    if (!dialog || !input || !submit || typeof dialog.showModal !== "function") {
      const promptMessage = form.dataset.confirmMessage || "";
      if (window.prompt(promptMessage) === username) form.submit();
      return;
    }
    pendingForm = form;
    if (message) message.textContent = form.dataset.confirmMessage || "";
    input.value = "";
    submit.disabled = true;
    dialog.showModal();
    input.focus();
  };

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    const username = form.dataset.confirmUser;
    if (username) {
      event.preventDefault();
      openAccountConfirm(form, username);
      return;
    }
    const text = form.dataset.confirm;
    if (text && !window.confirm(text)) event.preventDefault();
  });

  if (!dialog || !input || !submit) return;

  const matches = () => pendingForm && input.value === pendingForm.dataset.confirmUser;
  input.addEventListener("input", () => {
    submit.disabled = !matches();
  });
  submit.addEventListener("click", () => {
    if (!matches()) return;
    const form = pendingForm;
    pendingForm = null;
    dialog.close();
    form.submit();
  });
  dialog.addEventListener("close", () => {
    pendingForm = null;
    input.value = "";
    submit.disabled = true;
  });
})();

// Copy buttons (for example the one-time setup URL) fall back to a hidden
// textarea so they also work outside secure contexts.
document.addEventListener("click", (event) => {
  const target = event.target instanceof Element ? event.target.closest("[data-copy]") : null;
  if (!target) return;
  const value = target.getAttribute("data-copy") || "";
  // Copy controls can pair an icon with the label; replace only the label so
  // the icon survives the temporary "copied" message.
  const label = target.querySelector(".btn-label") || target;
  const original = label.textContent;
  const copied = (document.documentElement.lang || "ja").toLowerCase().startsWith("en") ? "Copied" : "コピーしました";

  const done = () => {
    label.textContent = copied;
    target.classList.add("copied");
    window.setTimeout(() => {
      label.textContent = original;
      target.classList.remove("copied");
    }, 1600);
  };

  const fallback = () => {
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      done();
    } catch (_) {
      // The input is still selectable, so the user can copy it by hand.
    }
    document.body.removeChild(area);
  };

  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(value).then(done).catch(fallback);
  } else {
    fallback();
  }
});

// Permission editors: search filters the grouped checkboxes and opens matching
// groups; group counters follow checkbox changes without a reload.
document.querySelectorAll("[data-perm-editor]").forEach((editor) => {
  const search = editor.querySelector("[data-perm-search]");
  const groups = Array.from(editor.querySelectorAll("[data-perm-group]"));

  const restoreGroups = () => {
    groups.forEach((group) => {
      group.hidden = false;
      group.querySelectorAll("[data-perm-item]").forEach((item) => {
        item.hidden = false;
      });
      if (group.dataset.searchPrevOpen !== undefined) {
        group.open = group.dataset.searchPrevOpen === "1";
        delete group.dataset.searchPrevOpen;
      }
    });
  };

  const applySearch = () => {
    const query = (search.value || "").trim().toLocaleLowerCase();
    if (!query) {
      restoreGroups();
      return;
    }
    groups.forEach((group) => {
      if (group.dataset.searchPrevOpen === undefined) {
        group.dataset.searchPrevOpen = group.open ? "1" : "0";
      }
      let matched = false;
      group.querySelectorAll("[data-perm-item]").forEach((item) => {
        const hit = (item.dataset.permText || "").toLocaleLowerCase().includes(query);
        item.hidden = !hit;
        if (hit) matched = true;
      });
      group.hidden = !matched;
      if (matched) group.open = true;
    });
  };

  if (search) {
    search.addEventListener("input", applySearch);
    search.addEventListener("search", applySearch);
  }

  editor.addEventListener("change", (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || input.name !== "perm") return;
    const item = input.closest("[data-perm-item]");
    if (item) {
      item.classList.toggle("is-on", input.checked);
      item.setAttribute("aria-pressed", input.checked ? "true" : "false");
    }
    const group = input.closest("[data-perm-group]");
    if (!group) return;
    const inputs = group.querySelectorAll('input[name="perm"]');
    let checked = 0;
    inputs.forEach((box) => {
      if (box.checked) checked++;
    });
    const counter = group.querySelector("[data-perm-count]");
    if (counter) counter.textContent = checked + "/" + inputs.length;
  });
});

// Per-user override chips toggle between allow and deny on tap; the trailing
// remove button clears the exception back to role inheritance before saving.
document.querySelectorAll("[data-override-row]").forEach((row) => {
  const toggle = row.querySelector("[data-override-toggle]");
  const allow = row.querySelector("[data-override-allow]");
  const deny = row.querySelector("[data-override-deny]");
  const remove = row.querySelector("[data-override-remove]");
  if (!(toggle instanceof HTMLElement) || !(allow instanceof HTMLInputElement) || !(deny instanceof HTMLInputElement)) return;

  const sync = () => {
    const allowed = allow.checked;
    row.classList.toggle("is-allow", allowed);
    row.classList.toggle("is-deny", !allowed);
    toggle.classList.toggle("is-allow", allowed);
    toggle.classList.toggle("is-deny", !allowed);
    toggle.setAttribute("aria-pressed", allowed ? "true" : "false");
  };

  allow.addEventListener("change", sync);

  if (remove instanceof HTMLButtonElement) {
    remove.addEventListener("click", () => {
      allow.checked = false;
      allow.disabled = true;
      deny.value = "inherit";
      row.hidden = true;
      const list = row.closest("[data-override-list]");
      if (list) {
        const hasRows = Array.from(list.querySelectorAll("[data-override-row]")).some((item) => !item.hidden);
        const empty = list.querySelector("[data-override-empty]");
        if (empty) empty.hidden = hasRows;
      }
    });
  }
});
