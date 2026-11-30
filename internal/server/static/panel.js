// Niwari control panel: drag the icon to move it. The position lives in
// localStorage, so it follows the user across proxied services and reloads.
(() => {
  "use strict";

  const STORAGE_KEY = "niwari-panel-position";
  const panel = document.querySelector("[data-niwari-panel]");
  if (!panel) return;
  const handle = panel.querySelector("summary");
  if (!handle) return;

  let suppressClick = false;

  function clamp(left, top) {
    const width = panel.offsetWidth || 0;
    const height = panel.offsetHeight || 0;
    return {
      left: Math.min(Math.max(4, left), Math.max(4, window.innerWidth - width - 4)),
      top: Math.min(Math.max(4, top), Math.max(4, window.innerHeight - height - 4)),
    };
  }

  function place(left, top) {
    const pos = clamp(left, top);
    panel.style.left = pos.left + "px";
    panel.style.top = pos.top + "px";
    panel.style.transform = "none";
    return pos;
  }

  function recall() {
    try {
      const value = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
      if (value && Number.isFinite(value.left) && Number.isFinite(value.top)) return value;
    } catch (_) {
      // localStorage can be unavailable; fall back to the default spot.
    }
    return null;
  }

  function remember() {
    const rect = panel.getBoundingClientRect();
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ left: rect.left, top: rect.top }));
    } catch (_) {
      // Ignore quota/private-mode failures; dragging still works.
    }
  }

  function init() {
    const pos = recall();
    if (pos) place(pos.left, pos.top);
    else place((window.innerWidth - panel.offsetWidth) / 2, 10);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    requestAnimationFrame(init);
  }

  // A drag that starts on the icon must not toggle the menu.
  handle.addEventListener(
    "click",
    (event) => {
      if (!suppressClick) return;
      event.preventDefault();
      event.stopPropagation();
      suppressClick = false;
    },
    true,
  );

  let drag = null;
  handle.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || !event.isPrimary) return;
    const rect = panel.getBoundingClientRect();
    drag = {
      id: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      left: rect.left,
      top: rect.top,
      moved: false,
    };
    try {
      handle.setPointerCapture(event.pointerId);
    } catch (_) {
      // Pointer capture is an optimisation; dragging still works without it.
    }
    handle.style.cursor = "grabbing";
  });

  handle.addEventListener("pointermove", (event) => {
    if (!drag || event.pointerId !== drag.id) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 4) return;
    drag.moved = true;
    place(drag.left + dx, drag.top + dy);
    event.preventDefault();
  });

  function finish(event) {
    if (!drag || event.pointerId !== drag.id) return;
    handle.style.cursor = "";
    if (drag.moved) {
      suppressClick = true;
      remember();
      setTimeout(() => {
        suppressClick = false;
      }, 400);
    }
    drag = null;
  }

  handle.addEventListener("pointerup", finish);
  handle.addEventListener("pointercancel", finish);

  window.addEventListener("resize", () => {
    const rect = panel.getBoundingClientRect();
    place(rect.left, rect.top);
  });
})();
