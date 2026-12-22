// Confirmation guards, copy buttons, permission chips and tooltips.
(() => {
  const dialog = document.getElementById("confirm-delete-user");
  const input = dialog ? dialog.querySelector("#confirm-delete-username") : null;
  const submit = dialog ? dialog.querySelector("#confirm-delete-submit") : null;
  const message = dialog ? dialog.querySelector("#confirm-delete-message") : null;
  let pendingForm = null;
  const matches = () => pendingForm && input && input.value === pendingForm.dataset.confirmUser;
  const openAccountConfirm = (form, username) => {
    if (!dialog || !input || !submit || typeof dialog.showModal !== "function") {
      if (window.prompt(form.dataset.confirmMessage || "") === username) form.submit();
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
    const form = event.target; if (!(form instanceof HTMLFormElement)) return;
    if (form.dataset.confirmUser) {
      event.preventDefault();
      openAccountConfirm(form, form.dataset.confirmUser);
      return;
    }
    if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) event.preventDefault();
  });
  if (dialog && input && submit) {
    input.addEventListener("input", () => { submit.disabled = !matches(); });
    submit.addEventListener("click", () => {
      if (!matches()) return;
      const form = pendingForm;
      pendingForm = null;
      dialog.close();
      form.submit();
    });
    dialog.addEventListener("close", () => { pendingForm = null; input.value = ""; submit.disabled = true; });
  }
})();
// Copy buttons fall back to a hidden textarea outside secure contexts.
document.addEventListener("click", (event) => {
  const target = event.target instanceof Element ? event.target.closest("[data-copy]") : null;
  if (!target) return;
  const value = target.getAttribute("data-copy") || "";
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
    } catch (_) { /* the input stays selectable for manual copy */ }
    document.body.removeChild(area);
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(value).then(done).catch(fallback);
  } else {
    fallback();
  }
});
// Tap/hover tooltips: CSS handles hover and focus, this keeps them open on tap.
document.addEventListener("click", (event) => {
  const host = event.target instanceof Element ? event.target.closest("[data-tooltip]") : null;
  document.querySelectorAll("[data-tip-open]").forEach((open) => {
    if (open !== host) open.removeAttribute("data-tip-open");
  });
  if (!host) return;
  const wasOpen = host.hasAttribute("data-tip-open");
  host.removeAttribute("data-tip-open");
  if (!wasOpen) host.setAttribute("data-tip-open", "");
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  document.querySelectorAll("[data-tip-open]").forEach((open) => open.removeAttribute("data-tip-open"));
});
const updateChip = (chip, effective) => {
  chip.classList.toggle("is-allow", effective);
  chip.classList.toggle("is-deny", !effective);
  chip.dataset.effective = effective ? "true" : "false";
  const toggle = chip.querySelector("[data-perm-toggle], [data-perm-chip-toggle]");
  if (toggle instanceof HTMLElement) {
    toggle.setAttribute("aria-pressed", effective ? "true" : "false");
    if (toggle.hasAttribute("data-perm-toggle")) toggle.classList.toggle("is-on", effective);
  }
  const use = chip.querySelector(".perm-mark use");
  if (use) use.setAttribute("href", effective ? "#i-check" : "#i-x");
};
const setTip = (chip, tip) => {
  if (!tip) return;
  chip.dataset.tooltip = tip;
  chip.setAttribute("title", tip);
};
document.querySelectorAll("[data-role-picker]").forEach((picker) => {
  const on = picker.dataset.tipOn || "";
  const off = picker.dataset.tipOff || "";
  picker.addEventListener("change", (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || input.type !== "checkbox") return;
    const chip = input.closest("[data-perm-chip]");
    if (!chip) return;
    updateChip(chip, input.checked);
    setTip(chip, input.checked ? on : off);
  });
});
// Shared permission editor: search, group counters, role chips and override chips.
document.querySelectorAll("[data-perm-editor]").forEach((editor) => {
  const search = editor.querySelector("[data-perm-search]");
  const groups = Array.from(editor.querySelectorAll("[data-perm-group]"));
  const isUser = editor.dataset.permMode === "user";
  const syncCount = (group) => {
    if (!group) return;
    const chips = Array.from(group.querySelectorAll("[data-perm-chip]"));
    const selected = chips.filter((chip) => {
      const checkbox = chip.querySelector('input[type="checkbox"]');
      if (checkbox instanceof HTMLInputElement) return checkbox.checked;
      return chip.dataset.effective === "true";
    }).length;
    const counter = group.querySelector("[data-perm-count]");
    if (counter) counter.textContent = selected + "/" + chips.length;
  };
  const syncTotal = () => {
    if (!isUser) return;
    const scope = editor.closest("form") || document;
    const counter = scope.querySelector("[data-effective-count]");
    if (!counter) return;
    const count = editor.querySelectorAll('[data-perm-chip][data-effective="true"]').length;
    const template = counter.dataset.countTemplate || "%d";
    counter.textContent = template.replace("%d", String(count));
  };
  const applyChip = (chip) => {
    const checkbox = chip.querySelector('input[type="checkbox"]');
    const effective = checkbox instanceof HTMLInputElement ? checkbox.checked : chip.dataset.effective === "true";
    updateChip(chip, effective);
    let tip = "";
    if (!isUser) tip = effective ? editor.dataset.tipOn : editor.dataset.tipOff;
    else if (chip.dataset.override === "allow") tip = editor.dataset.tipAllowOverride;
    else if (chip.dataset.override === "deny") tip = editor.dataset.tipDenyOverride;
    else tip = effective ? editor.dataset.tipAllowInherit : editor.dataset.tipDenyInherit;
    setTip(chip, tip);
  };
  const setOverride = (chip, override) => {
    const inherited = chip.dataset.inherited === "true";
    chip.dataset.override = override;
    chip.dataset.effective = (override === "allow" || (override === "inherit" && inherited)) ? "true" : "false";
    chip.classList.toggle("is-override", override !== "inherit");
    chip.classList.toggle("is-inherited", override === "inherit");
    const hidden = chip.querySelector("[data-perm-override-input]");
    if (hidden instanceof HTMLInputElement) hidden.value = override;
    const clear = chip.querySelector("[data-perm-chip-clear]");
    if (clear instanceof HTMLElement) clear.hidden = override === "inherit";
    applyChip(chip);
    syncCount(chip.closest("[data-perm-group]"));
    syncTotal();
  };
  const restoreGroups = () => {
    groups.forEach((group) => {
      group.hidden = false;
      group.querySelectorAll("[data-perm-item]").forEach((item) => { item.hidden = false; });
      if (group.dataset.searchPrevOpen !== undefined) {
        group.open = group.dataset.searchPrevOpen === "1";
        delete group.dataset.searchPrevOpen;
      }
    });
  };
  const applySearch = () => {
    const query = (search.value || "").trim().toLocaleLowerCase();
    if (!query) return restoreGroups();
    groups.forEach((group) => {
      if (group.dataset.searchPrevOpen === undefined) group.dataset.searchPrevOpen = group.open ? "1" : "0";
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
    const checkbox = event.target;
    if (!(checkbox instanceof HTMLInputElement) || checkbox.type !== "checkbox") return;
    const chip = checkbox.closest("[data-perm-chip]");
    if (!chip) return;
    applyChip(chip);
    syncCount(chip.closest("[data-perm-group]"));
    syncTotal();
  });
  editor.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const toggle = target ? target.closest("[data-perm-chip-toggle]") : null, clear = target ? target.closest("[data-perm-chip-clear]") : null;
    const chip = (toggle || clear) ? (toggle || clear).closest("[data-perm-chip]") : null;
    if (!chip) return;
    if (toggle) setOverride(chip, chip.dataset.effective === "true" ? "deny" : "allow");
    else if (clear) setOverride(chip, "inherit");
  });
  syncTotal();
});
