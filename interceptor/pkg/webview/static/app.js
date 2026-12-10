(function () {
  "use strict";

  function storageGet(key) {
    try {
      return window.sessionStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function storageSet(key, value) {
    try {
      window.sessionStorage.setItem(key, value);
    } catch (_) {
      // Ignore storage failures when browser policy blocks sessionStorage.
    }
  }

  // Copy-to-clipboard with stable feedback and failure handling
  function flashCopyFeedback(btn, label) {
    if (!btn.dataset.origLabel) {
      btn.dataset.origLabel = btn.textContent;
    }
    if (btn._copyTimer) {
      clearTimeout(btn._copyTimer);
    }
    btn.textContent = label;
    btn._copyTimer = setTimeout(function () {
      btn.textContent = btn.dataset.origLabel;
      btn._copyTimer = null;
    }, 1500);
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[data-copy]");
    if (!btn) return;
    var text = btn.getAttribute("data-copy");
    if (!text) return;
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      flashCopyFeedback(btn, "Copy unavailable");
      return;
    }
    navigator.clipboard.writeText(text).then(
      function () { flashCopyFeedback(btn, "Copied \u2713"); },
      function () { flashCopyFeedback(btn, "Copy failed"); }
    );
  });

  // Relative timestamps with exact UTC tooltip
  function formatRelative(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    var sec = Math.floor((Date.now() - d.getTime()) / 1000);
    if (sec < 0) {
      var ahead = Math.abs(sec);
      if (ahead < 60) return "just now";
      var aheadMin = Math.floor(ahead / 60);
      if (aheadMin < 60) return "in " + aheadMin + "m";
      var aheadHr = Math.floor(aheadMin / 60);
      if (aheadHr < 24) return "in " + aheadHr + "h";
      return "in " + Math.floor(aheadHr / 24) + "d";
    }
    if (sec < 60) return sec + "s ago";
    var min = Math.floor(sec / 60);
    if (min < 60) return min + "m ago";
    var hr = Math.floor(min / 60);
    if (hr < 24) return hr + "h ago";
    return Math.floor(hr / 24) + "d ago";
  }
  document.querySelectorAll("[data-iso-time]").forEach(function (el) {
    var iso = el.getAttribute("data-iso-time");
    if (!iso) return;
    el.setAttribute("title", iso);
    el.textContent = formatRelative(iso);
  });

  // PatternFly Tabs (incident page) with ARIA state and keyboard navigation
  var tabs = Array.prototype.slice.call(document.querySelectorAll(".pf-tab[data-tab]"));
  if (tabs.length) {
    function activateTab(tab, focusTab) {
      var target = tab.getAttribute("data-tab");
      tabs.forEach(function (t) {
        var selected = t === tab;
        t.classList.toggle("active", selected);
        t.setAttribute("aria-selected", String(selected));
        t.setAttribute("tabindex", selected ? "0" : "-1");
      });
      document.querySelectorAll(".pf-tab-panel").forEach(function (p) {
        var active = p.getAttribute("data-panel") === target;
        p.classList.toggle("active", active);
        p.hidden = !active;
      });
      if (focusTab) tab.focus();
    }

    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () {
        activateTab(tab, false);
      });
      tab.addEventListener("keydown", function (ev) {
        var next = -1;
        if (ev.key === "ArrowRight") next = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") next = 0;
        else if (ev.key === "End") next = tabs.length - 1;
        if (next !== -1) {
          ev.preventDefault();
          activateTab(tabs[next], true);
        }
      });
    });
  }

  // Index page: live filter, status chips, Hide E2E, sessionStorage persistence, auto-refresh
  var filterInput = document.getElementById("cad-filter-input");
  var hideE2E = document.getElementById("cad-hide-e2e");
  var chips = document.querySelectorAll(".pf-chip[data-status]");
  var rows = document.querySelectorAll("tbody tr[data-status]");
  var countEl = document.getElementById("cad-visible-count");

  if (rows.length || filterInput) {
    var activeStatus = storageGet("cadview_status") || "all";
    if (filterInput) filterInput.value = storageGet("cadview_q") || "";
    if (hideE2E) hideE2E.checked = storageGet("cadview_hide_e2e") === "true";

    function applyFilter() {
      var q = filterInput ? filterInput.value.trim().toLowerCase() : "";
      var noE2E = hideE2E ? hideE2E.checked : false;
      storageSet("cadview_status", activeStatus);
      storageSet("cadview_q", q);
      storageSet("cadview_hide_e2e", String(noE2E));

      chips.forEach(function (c) {
        var selected = c.getAttribute("data-status") === activeStatus;
        c.classList.toggle("active", selected);
        c.setAttribute("aria-pressed", String(selected));
      });

      var visible = 0;
      rows.forEach(function (row) {
        var st = row.getAttribute("data-status") || "";
        var e2e = row.getAttribute("data-e2e") === "true";
        var hay = (row.getAttribute("data-search") || "").toLowerCase();
        var ok = (activeStatus === "all" || st === activeStatus) &&
                 (!noE2E || !e2e) &&
                 (!q || hay.indexOf(q) !== -1);
        row.classList.toggle("hidden", !ok);
        if (ok) visible++;
      });
      if (countEl) countEl.textContent = visible + " of " + rows.length + " shown";
    }

    chips.forEach(function (c) {
      c.addEventListener("click", function () {
        activeStatus = c.getAttribute("data-status") || "all";
        applyFilter();
      });
    });
    if (filterInput) filterInput.addEventListener("input", applyFilter);
    if (hideE2E) hideE2E.addEventListener("change", applyFilter);

    // Keyboard shortcuts: '/' focuses search, Escape clears
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "/" && document.activeElement !== filterInput &&
          !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) {
        ev.preventDefault();
        if (filterInput) filterInput.focus();
      } else if (ev.key === "Escape" && document.activeElement === filterInput) {
        filterInput.value = "";
        applyFilter();
        filterInput.blur();
      }
    });

    applyFilter();
  }

  // Optional 60s background auto-refresh (pauses when tab is hidden)
  var autoRefresh = document.getElementById("cad-auto-refresh");
  if (autoRefresh) {
    autoRefresh.checked = storageGet("cadview_autorefresh") === "true";
    autoRefresh.addEventListener("change", function () {
      storageSet("cadview_autorefresh", String(autoRefresh.checked));
    });
    setInterval(function () {
      if (autoRefresh.checked && !document.hidden) {
        window.location.reload();
      }
    }, 60000);
  }
})();
