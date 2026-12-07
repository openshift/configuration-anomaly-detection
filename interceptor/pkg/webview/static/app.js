(function () {
  "use strict";

  // Copy-to-clipboard with "Copied" feedback
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[data-copy]");
    if (!btn || !navigator.clipboard) return;
    var text = btn.getAttribute("data-copy");
    if (!text) return;
    navigator.clipboard.writeText(text).then(function () {
      var orig = btn.textContent;
      btn.textContent = "Copied \u2713";
      setTimeout(function () { btn.textContent = orig; }, 1500);
    });
  });

  // Relative timestamps with exact UTC tooltip
  function formatRelative(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    var sec = Math.floor((Date.now() - d.getTime()) / 1000);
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

  // PatternFly Tabs (incident page)
  var tabs = document.querySelectorAll(".pf-tab[data-tab]");
  if (tabs.length) {
    tabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        var target = tab.getAttribute("data-tab");
        tabs.forEach(function (t) { t.classList.toggle("active", t === tab); });
        document.querySelectorAll(".pf-tab-panel").forEach(function (p) {
          p.classList.toggle("active", p.getAttribute("data-panel") === target);
        });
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
    var activeStatus = sessionStorage.getItem("cadview_status") || "all";
    if (filterInput) filterInput.value = sessionStorage.getItem("cadview_q") || "";
    if (hideE2E) hideE2E.checked = sessionStorage.getItem("cadview_hide_e2e") === "true";

    function applyFilter() {
      var q = filterInput ? filterInput.value.trim().toLowerCase() : "";
      var noE2E = hideE2E ? hideE2E.checked : false;
      sessionStorage.setItem("cadview_status", activeStatus);
      sessionStorage.setItem("cadview_q", q);
      sessionStorage.setItem("cadview_hide_e2e", String(noE2E));

      chips.forEach(function (c) {
        c.classList.toggle("active", c.getAttribute("data-status") === activeStatus);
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
    autoRefresh.checked = sessionStorage.getItem("cadview_autorefresh") === "true";
    autoRefresh.addEventListener("change", function () {
      sessionStorage.setItem("cadview_autorefresh", String(autoRefresh.checked));
    });
    setInterval(function () {
      if (autoRefresh.checked && !document.hidden) {
        window.location.reload();
      }
    }, 60000);
  }
})();
