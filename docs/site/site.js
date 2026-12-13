/* Offline landing page behaviour: theme toggle (with iframe sync),
   copy buttons, and keyboard-accessible install tabs. */
(function () {
  "use strict";

  var THEME_KEY = "glassgate-theme";
  var root = document.documentElement;
  var toggle = document.getElementById("theme-toggle");

  function systemDark() {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  function currentTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return systemDark() ? "dark" : "light";
  }
  function reflect(theme) {
    if (!toggle) return;
    var dark = theme === "dark";
    toggle.setAttribute("aria-pressed", dark ? "true" : "false");
    toggle.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
    var label = toggle.querySelector(".theme-switch-label");
    if (label) label.textContent = dark ? "Light" : "Dark";
  }
  function applyTheme(theme, persist) {
    root.setAttribute("data-theme", theme);
    reflect(theme);
    if (persist) {
      try { localStorage.setItem(THEME_KEY, theme); } catch (e) { /* storage unavailable */ }
    }
    var frame = document.querySelector(".win-frame");
    if (frame && frame.contentWindow) {
      try { frame.contentWindow.postMessage({ type: "demo-theme", theme: theme }, window.location.origin || "*"); } catch (e) { /* ignore */ }
    }
  }

  (function initTheme() {
    var saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (e) { /* storage unavailable */ }
    if (saved === "dark" || saved === "light") applyTheme(saved, false);
    else reflect(currentTheme());
  })();

  if (toggle) {
    toggle.addEventListener("click", function () {
      applyTheme(currentTheme() === "dark" ? "light" : "dark", true);
    });
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      if (ok) resolve(); else reject(new Error("copy failed"));
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll(".copy[data-copy]"), function (btn) {
    var original = btn.textContent;
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target) return;
      copyText(target.textContent.trim()).then(function () {
        btn.textContent = "Copied";
        btn.classList.add("is-done");
      }, function () {
        btn.textContent = "Select it";
      }).then(function () {
        setTimeout(function () {
          btn.textContent = original;
          btn.classList.remove("is-done");
        }, 1600);
      });
    });
  });

  Array.prototype.forEach.call(document.querySelectorAll("[role=tablist]"), function (tablist) {
    var tabs = Array.prototype.slice.call(tablist.querySelectorAll("[role=tab]"));
    if (!tabs.length) return;
    var select = function (tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.setAttribute("tabindex", on ? "0" : "-1");
        var pane = document.getElementById(t.getAttribute("aria-controls"));
        if (pane) pane.hidden = !on;
      });
      if (focus) tab.focus();
    };
    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () { select(tab, false); });
      tab.addEventListener("keydown", function (ev) {
        var j = null;
        if (ev.key === "ArrowRight") j = (i + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") j = 0;
        else if (ev.key === "End") j = tabs.length - 1;
        if (j !== null) { ev.preventDefault(); select(tabs[j], true); }
      });
    });
    if ((navigator.userAgent || "").indexOf("Windows") !== -1) {
      var win = tabs.filter(function (t) { return t.id === "tab-win"; })[0];
      if (win) select(win, false);
    }
  });
})();
