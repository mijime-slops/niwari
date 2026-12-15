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

// Per-user permission chips: tapping a chip flips its effective permission by
// setting the opposite override; the clear button returns it to role inherit.
document.querySelectorAll("[data-perm-chip-list]").forEach((list) => {
  const chips = Array.from(list.querySelectorAll("[data-perm-chip]"));
  const labels = {
    allow: list.dataset.labelAllow || "Allow",
    deny: list.dataset.labelDeny || "Deny",
    override: list.dataset.labelOverride || "Override",
    inherit: list.dataset.labelInherit || "Inherit",
  };
  const counter = document.querySelector("[data-effective-count]");

  const syncCount = () => {
    if (!(counter instanceof HTMLElement)) return;
    const count = chips.filter((chip) => chip.dataset.effective === "true").length;
    const template = counter.dataset.countTemplate || "%d";
    counter.textContent = template.replace("%d", String(count));
  };

  const setChip = (chip, override) => {
    let effective = chip.dataset.inherited === "true";
    if (override === "allow") effective = true;
    else if (override === "deny") effective = false;

    chip.dataset.override = override;
    chip.dataset.effective = effective ? "true" : "false";
    chip.classList.toggle("is-allow", effective);
    chip.classList.toggle("is-deny", !effective);
    chip.classList.toggle("is-override", override !== "inherit");
    chip.classList.toggle("is-inherited", override === "inherit");
    const toggle = chip.querySelector("[data-perm-chip-toggle]");
    if (toggle instanceof HTMLElement) toggle.setAttribute("aria-pressed", effective ? "true" : "false");
    const effect = chip.querySelector("[data-perm-chip-effect]");
    if (effect) effect.textContent = effective ? labels.allow : labels.deny;
    const source = chip.querySelector("[data-perm-chip-source]");
    if (source) source.textContent = override === "inherit" ? labels.inherit : labels.override;
    const input = chip.querySelector("[data-perm-override-input]");
    if (input instanceof HTMLInputElement) input.value = override;
    const clear = chip.querySelector("[data-perm-chip-clear]");
    if (clear instanceof HTMLElement) clear.hidden = override === "inherit";
  };

  chips.forEach((chip) => {
    const toggle = chip.querySelector("[data-perm-chip-toggle]");
    const clear = chip.querySelector("[data-perm-chip-clear]");
    if (toggle instanceof HTMLButtonElement) {
      toggle.addEventListener("click", () => {
        if (chip.dataset.effective === "true") {
          setChip(chip, "deny");
        } else {
          setChip(chip, "allow");
        }
        syncCount();
      });
    }
    if (clear instanceof HTMLButtonElement) {
      clear.addEventListener("click", () => {
        setChip(chip, "inherit");
        syncCount();
      });
    }
  });
});
