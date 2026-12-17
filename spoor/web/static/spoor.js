/* Spoor UI behaviours. Plain JS, no dependencies besides HTMX (loaded separately).
   Everything uses event delegation, so it keeps working after HTMX swaps. */
(function () {
  "use strict";

  var THEME_KEY = "spoor-theme";
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  /* ---------------------------------------------------------------- theme */
  function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem(THEME_KEY, theme); } catch (e) { /* private mode etc. */ }
    $$("[data-theme-toggle]").forEach(function (b) {
      b.setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
    });
  }

  /* ---------------------------------------------------------------- toasts */
  function dismissToast(toast) {
    if (!toast || toast.classList.contains("leaving")) return;
    toast.classList.add("leaving");
    setTimeout(function () { toast.remove(); }, 220);
  }
  function armToasts() {
    $$(".toast").forEach(function (t) {
      if (t.dataset.armed) return;
      t.dataset.armed = "1";
      var timer = setTimeout(function () { dismissToast(t); }, 5000);
      t.addEventListener("mouseenter", function () { clearTimeout(timer); });
      t.addEventListener("mouseleave", function () { timer = setTimeout(function () { dismissToast(t); }, 2500); });
    });
    // Drop ?ok= / ?err= from the URL so a reload doesn't replay the message.
    try {
      var url = new URL(window.location.href);
      if (url.searchParams.has("ok") || url.searchParams.has("err")) {
        url.searchParams.delete("ok");
        url.searchParams.delete("err");
        history.replaceState(null, "", url.pathname + (url.search || "") + url.hash);
      }
    } catch (e) { /* old browser: keep the URL */ }
  }

  /* ---------------------------------------------------------------- confirm modal */
  var pendingForm = null;
  var pendingSubmitter = null;
  function openConfirm(form, submitter) {
    var dlg = $("#confirm-modal");
    if (!dlg || typeof dlg.showModal !== "function") {
      // Fallback for browsers without <dialog>.
      if (window.confirm(form.dataset.confirm)) { form.dataset.confirmed = "1"; submitForm(form, submitter); }
      return;
    }
    pendingForm = form;
    pendingSubmitter = submitter;
    var danger = form.dataset.confirmVariant === "danger";
    $("#confirm-title", dlg).textContent = form.dataset.confirmTitle || "Are you sure?";
    $("#confirm-body", dlg).textContent = form.dataset.confirm;
    var ok = $("#confirm-ok", dlg);
    ok.textContent = form.dataset.confirmOk || "Confirm";
    ok.className = "btn " + (danger ? "btn-danger" : "btn-primary");
    $(".modal-icon", dlg).className = "modal-icon" + (danger ? " danger" : "");
    dlg.showModal();
    $("#confirm-cancel", dlg).focus();
  }
  function submitForm(form, submitter) {
    if (typeof form.requestSubmit === "function") form.requestSubmit(submitter || undefined);
    else form.submit();
  }

  /* ---------------------------------------------------------------- dirty forms */
  function serialize(form) {
    var parts = [];
    $$("input, select, textarea", form).forEach(function (el) {
      if (!el.name) return;
      if ((el.type === "checkbox" || el.type === "radio") && !el.checked) return;
      parts.push(el.name + "=" + el.value);
    });
    return parts.join("&");
  }
  function checkDirty(form) {
    var bar = $("[data-savebar]", form) || $("[data-savebar]");
    if (!bar) return;
    var dirty = serialize(form) !== form.dataset.initial;
    bar.classList.toggle("visible", dirty);
    bar.setAttribute("aria-hidden", dirty ? "false" : "true");
    $$("button, a", bar).forEach(function (el) { el.tabIndex = dirty ? 0 : -1; });
  }

  /* ---------------------------------------------------------------- range + reveal */
  function updateRange(input) {
    var out = document.getElementById(input.dataset.output);
    var v = parseFloat(input.value);
    var min = parseFloat(input.min || 0), max = parseFloat(input.max || 1);
    input.style.setProperty("--fill", ((v - min) / (max - min)) * 100 + "%");
    if (!out) return;
    var label = v <= 0 ? "Off" : v < 0.35 ? "Low" : v < 0.65 ? "Medium" : "High";
    out.textContent = label + " · " + Math.round(v * 100) + "%";
  }
  function updateReveal(input) {
    var target = document.getElementById(input.dataset.reveals);
    if (target) target.hidden = !input.checked;
  }

  /* ---------------------------------------------------------------- target mode */
  // Add target: the Agent / Agentless choice shows only that mode's fields. Hidden fields sit
  // in a disabled fieldset, so their "required" doesn't block the form and they aren't sent.
  function updateMode(form) {
    var checked = form && form.querySelector("input[data-mode-switch]:checked");
    if (!checked) return;
    $$("[data-mode-only]", form).forEach(function (el) {
      var on = el.dataset.modeOnly === checked.value;
      el.hidden = !on;
      el.disabled = !on;
    });
  }

  /* ---------------------------------------------------------------- table filters */
  function applyFilters(root) {
    var filters = $$("[data-filter]", root);
    var rows = $$("tbody tr[data-row]", root);
    var shown = 0;
    rows.forEach(function (row) {
      var ok = filters.every(function (f) { return !f.value || row.dataset[f.dataset.filter] === f.value; });
      row.hidden = !ok;
      if (ok) shown++;
    });
    var empty = $("[data-filter-empty]", root);
    if (empty) empty.hidden = shown !== 0;
    var count = $("[data-filter-count]", root);
    if (count) count.textContent = shown + " of " + rows.length + " campaigns";
  }

  /* ---------------------------------------------------------------- copy */
  function copyText(text, btn) {
    var feedback = btn.dataset.copyFeedback ? document.getElementById(btn.dataset.copyFeedback) : null;
    function done() {
      btn.classList.add("copied");
      var label = btn.getAttribute("aria-label");
      btn.setAttribute("aria-label", "Copied");
      btn.setAttribute("title", "Copied");
      if (feedback) feedback.textContent = "Copied to clipboard";
      var live = $("#sr-live");
      if (live) live.textContent = "Copied to clipboard";
      setTimeout(function () {
        btn.classList.remove("copied");
        if (label) { btn.setAttribute("aria-label", label); btn.setAttribute("title", label); }
        if (feedback) feedback.textContent = "";
      }, 2500);
    }
    function failed() {
      if (feedback) feedback.textContent = "Copy failed. Select the command and copy it manually.";
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { if (legacyCopy(text)) done(); else failed(); });
    } else { if (legacyCopy(text)) done(); else failed(); }
  }
  function legacyCopy(text) {
    // Spoor is usually served over plain HTTP on a lab IP, where navigator.clipboard is unavailable.
    var ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    var copied = false;
    try { copied = document.execCommand("copy"); } catch (e) { /* ignore */ }
    ta.remove();
    return copied;
  }

  /* ---------------------------------------------------------------- events */
  document.addEventListener("click", function (e) {
    var t = e.target;

    var themeBtn = t.closest("[data-theme-toggle]");
    if (themeBtn) {
      setTheme(document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light");
      return;
    }

    var navBtn = t.closest("[data-nav-toggle]");
    if (navBtn) {
      var app = $(".app");
      var open = app.classList.toggle("nav-open");
      navBtn.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }

    var closeToast = t.closest("[data-toast-close]");
    if (closeToast) { dismissToast(closeToast.closest(".toast")); return; }

    var opener = t.closest("[data-open-dialog]");
    if (opener) {
      var dlg = document.getElementById(opener.dataset.openDialog);
      if (dlg && dlg.showModal) { dlg.showModal(); var f = $("input:not([type=hidden]), select, textarea", dlg); if (f) f.focus(); }
      var menu = opener.closest("details.menu");
      if (menu) menu.open = false;
      return;
    }

    var closer = t.closest("[data-close-dialog]");
    if (closer) { var d = closer.closest("dialog"); if (d) d.close("cancel"); return; }

    // Click on a dialog's backdrop closes it.
    if (t.tagName === "DIALOG" && t.open) {
      var r = t.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) t.close("cancel");
    }

    var copyBtn = t.closest("[data-copy], [data-copy-target]");
    if (copyBtn) {
      var text = copyBtn.dataset.copy;
      if (copyBtn.dataset.copyTarget) {
        var src = document.getElementById(copyBtn.dataset.copyTarget);
        text = src ? src.textContent : "";
      }
      copyText(text || "", copyBtn);
      return;
    }

    var discard = t.closest("[data-discard]");
    if (discard) {
      var form = discard.closest("form");
      form.reset();
      $$("input[type=range]", form).forEach(updateRange);
      $$("[data-reveals]", form).forEach(updateReveal);
      checkDirty(form);
      return;
    }

    // Close open action menus when clicking elsewhere.
    $$("details.menu[open]").forEach(function (m) { if (!m.contains(t)) m.open = false; });
  });

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") {
      $$("details.menu[open]").forEach(function (m) { m.open = false; var s = $("summary", m); if (s) s.focus(); });
      var app = $(".app.nav-open");
      if (app) { app.classList.remove("nav-open"); var b = $("[data-nav-toggle]"); if (b) { b.setAttribute("aria-expanded", "false"); b.focus(); } }
    }
  });

  // Confirm modal: intercept forms that carry data-confirm (capture phase, before HTMX/default).
  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (form.dataset.confirm && !form.dataset.confirmed) {
      e.preventDefault();
      e.stopPropagation();
      openConfirm(form, e.submitter);
    }
  }, true);

  // Loading state on normal (non-HTMX) form submits.
  document.addEventListener("submit", function (e) {
    if (e.defaultPrevented) return;
    var btn = e.submitter || $("button[type=submit]", e.target);
    if (btn && btn.classList.contains("btn")) {
      btn.classList.add("is-loading");
      btn.setAttribute("aria-busy", "true");
    }
    delete e.target.dataset.confirmed;
    var form = e.target;
    if (form.hasAttribute("data-dirty-track")) form.dataset.initial = serialize(form);
  });
  // Coming back via bfcache: clear stale spinners.
  window.addEventListener("pageshow", function () {
    $$(".btn.is-loading").forEach(function (b) { b.classList.remove("is-loading"); b.removeAttribute("aria-busy"); });
  });

  document.addEventListener("input", function (e) {
    var t = e.target;
    if (t.matches && t.matches("input[type=range][data-output]")) updateRange(t);
    var form = t.closest && t.closest("form[data-dirty-track]");
    if (form) checkDirty(form);
  });
  document.addEventListener("change", function (e) {
    var t = e.target;
    if (t.matches && t.matches("[data-reveals]")) updateReveal(t);
    if (t.matches && t.matches("input[data-mode-switch]")) updateMode(t.form);
    if (t.matches && t.matches("[data-filter]")) applyFilters(t.closest("[data-filter-table]"));
    var form = t.closest && t.closest("form[data-dirty-track]");
    if (form) checkDirty(form);
  });

  function init(root) {
    $$("input[type=range][data-output]", root).forEach(updateRange);
    $$("[data-reveals]", root).forEach(updateReveal);
    $$("form", root).forEach(function (f) {
      if (f.querySelector("input[data-mode-switch]")) updateMode(f);
    });
    $$("form[data-dirty-track]", root).forEach(function (f) { f.dataset.initial = serialize(f); checkDirty(f); });
    $$("[data-filter-table]", root).forEach(applyFilters);
    armToasts();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var theme = document.documentElement.getAttribute("data-theme") || "dark";
    setTheme(theme);

    var dlg = $("#confirm-modal");
    if (dlg) {
      dlg.addEventListener("close", function () {
        var form = pendingForm, submitter = pendingSubmitter;
        pendingForm = null; pendingSubmitter = null;
        if (dlg.returnValue === "ok" && form) {
          form.dataset.confirmed = "1";
          submitForm(form, submitter);
        }
      });
    }
    $$("dialog[data-autoopen]").forEach(function (d) { if (d.showModal) d.showModal(); });
    $$("dialog[data-close-href]").forEach(function (d) {
      d.addEventListener("close", function () {
        try { history.replaceState(null, "", d.dataset.closeHref); } catch (e) { /* ignore */ }
      });
    });
    init(document);
    handleHash(location.hash);
  });

  /* ---------------------------------------------------------------- hash links */
  // Links like /targets#add-target open that drawer; /#run-now and /settings#safety scroll to
  // the section, highlight it and focus its first usable field (sections opt in with
  // data-hash-focus).
  function handleHash(hash) {
    if (!hash || hash.length < 2) return;
    var el = document.getElementById(decodeURIComponent(hash.slice(1)));
    if (!el) return;
    if (el.tagName === "DIALOG") {
      if (!el.open && el.showModal) el.showModal();
      el.addEventListener("close", function () {
        if (location.hash === hash) history.replaceState(null, "", location.pathname + location.search);
      }, { once: true });
      return;
    }
    if (!el.hasAttribute("data-hash-focus")) return;
    var field = $("input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled])", el);
    el.classList.add("flash");
    setTimeout(function () { el.classList.remove("flash"); }, 1600);
    if (field) setTimeout(function () { field.focus(); }, 60);
  }
  window.addEventListener("hashchange", function () { handleHash(location.hash); });
  document.addEventListener("click", function (e) {
    // Same-hash clicks fire no hashchange; handle them directly.
    var a = e.target.closest && e.target.closest('a[href*="#"]');
    if (!a || a.pathname !== location.pathname || a.hash !== location.hash) return;
    handleHash(a.hash);
  });

  // After HTMX swaps: re-init widgets in the new content and open preflight panels.
  document.addEventListener("htmx:afterSwap", function (e) {
    init(e.target);
    var details = e.target.closest && e.target.closest("details");
    if (details) details.open = true;
  });
  document.addEventListener("htmx:afterSettle", function (e) {
    var swapped = e.detail && e.detail.elt;
    if (swapped && swapped.closest) {
      var details = swapped.closest("details.pf-details");
      if (details) details.open = true;
    }
  });
})();
