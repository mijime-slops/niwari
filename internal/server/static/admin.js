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

// Admin sections are tabs. The active tab is mirrored to the URL hash so a
// reload or a shared link opens the same section, and remembered for this tab
// so a form post (which renders the page again) does not jump back to the
// overview. Without JavaScript every panel stays visible: noscript.css hides
// the inert tab bar instead.
(() => {
  const tablist = document.querySelector(".tabs");
  if (!tablist) return;

  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  if (!tabs.length) return;

  const panels = new Map();
  for (const tab of tabs) {
    const panel = document.getElementById(tab.getAttribute("aria-controls") || "");
    if (panel) panels.set(tab.dataset.tab, panel);
  }

  const names = tabs.map((tab) => tab.dataset.tab).filter(Boolean);
  const storageKey = "niwari-admin-tab";

  const fromHash = () => {
    const name = window.location.hash.replace(/^#/, "");
    return names.includes(name) ? name : "";
  };

  const recall = () => {
    try {
      const saved = window.sessionStorage.getItem(storageKey) || "";
      return names.includes(saved) ? saved : "";
    } catch (_) {
      return "";
    }
  };

  const remember = (name) => {
    try {
      window.sessionStorage.setItem(storageKey, name);
    } catch (_) {
      // Storage can be unavailable; switching still works for this page.
    }
  };

  const focusTab = (name) => {
    const tab = tabs.find((candidate) => candidate.dataset.tab === name);
    if (tab) tab.focus();
  };

  function select(name, { moveFocus = false, updateURL = true } = {}) {
    for (const tab of tabs) {
      const active = tab.dataset.tab === name;
      tab.setAttribute("aria-selected", active ? "true" : "false");
      tab.tabIndex = active ? 0 : -1;
      const panel = panels.get(tab.dataset.tab);
      if (panel) panel.hidden = !active;
    }
    remember(name);
    if (updateURL) window.history.replaceState(null, "", "#" + name);
    if (moveFocus) focusTab(name);
  }

  const step = (direction) => {
    const current = tabs.findIndex((tab) => tab.getAttribute("aria-selected") === "true");
    const next = (Math.max(current, 0) + direction + tabs.length) % tabs.length;
    select(tabs[next].dataset.tab, { moveFocus: true });
  };

  for (const tab of tabs) {
    tab.addEventListener("click", (event) => {
      event.preventDefault();
      select(tab.dataset.tab);
    });
    tab.addEventListener("keydown", (event) => {
      if (event.key === "ArrowRight") {
        event.preventDefault();
        step(1);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        step(-1);
      } else if (event.key === "Home") {
        event.preventDefault();
        select(tabs[0].dataset.tab, { moveFocus: true });
      } else if (event.key === "End") {
        event.preventDefault();
        select(tabs[tabs.length - 1].dataset.tab, { moveFocus: true });
      }
    });
  }

  window.addEventListener("hashchange", () => {
    const name = fromHash();
    if (name) select(name, { updateURL: false });
  });

  select(fromHash() || recall() || names[0], { updateURL: false });
})();
