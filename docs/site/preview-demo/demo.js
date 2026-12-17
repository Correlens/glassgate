/* Glassgate modal Web Inspector preview synced with parent tui.js via localStorage + postMessage. */
(function () {
  "use strict";

  var STORAGE_KEY = "glassgate-demo-state-v1";
  var THEME_KEY = "glassgate-theme";

  function defaultState() {
    return {
      running: true,
      mode: "transparent",
      blockRules: [
        { id: "rw-1", name: "Block Token Leak", action: "block", part: "uri,body", pattern: "SECRET_TOKEN_99", enabled: true, hits: 1 }
      ],
      fixturesApplied: ["ai-coding-clis"],
      flows: [
        { id: "f-104", proc: "node", host: "api.github.com", method: "GET", path: "/zen", verdict: "ALLOWED", proto: "HTTPS/2" },
        { id: "f-103", proc: "cli-app", host: "play.googleapis.com", method: "POST", path: "/log?format=raw", verdict: "SINKHOLED", proto: "Protobuf" },
        { id: "f-102", proc: "curl", host: "example.com", method: "POST", path: "/upload?k=SECRET_TOKEN_99", verdict: "BLOCKED", proto: "HTTP/1.1" }
      ],
      logs: ["[ggate] Ready on 127.0.0.1:8090"]
    };
  }

  function validatedState(input) {
    var clean = defaultState();
    if (!input || typeof input !== "object") return clean;
    if (typeof input.running === "boolean") clean.running = input.running;
    if (["proxy", "transparent", "portal", "off"].indexOf(input.mode) !== -1) clean.mode = input.mode;
    ["blockRules", "fixturesApplied", "flows", "logs"].forEach(function (key) {
      if (Array.isArray(input[key])) clean[key] = input[key].slice(0, 500);
    });
    return clean;
  }

  function loadState() {
    try {
      var raw = localStorage.getItem(STORAGE_KEY);
      if (raw) return validatedState(JSON.parse(raw));
    } catch (e) { /* ignore */ }
    return defaultState();
  }

  var state = loadState();
  try {
    var savedTheme = localStorage.getItem(THEME_KEY);
    if (savedTheme === "dark" || savedTheme === "light") document.documentElement.setAttribute("data-theme", savedTheme);
  } catch (e) { /* ignore */ }

  function saveState() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); } catch (e) { /* ignore */ }
    if (window.parent && window.parent !== window) {
      try { window.parent.postMessage({ type: "demo-state", state: state }, window.location.origin || "*"); } catch (e) { /* ignore */ }
    }
  }

  window.addEventListener("message", function (ev) {
    if (ev.origin !== window.location.origin) return;
    if (!ev.source || (ev.source !== window.parent && ev.source !== window.frames[0])) return;
    if (!ev.data || typeof ev.data !== "object") return;
    if (ev.data.type === "demo-theme" && (ev.data.theme === "dark" || ev.data.theme === "light")) {
      document.documentElement.setAttribute("data-theme", ev.data.theme);
    }
    if (ev.data.type === "demo-state" && ev.data.state) {
      state = validatedState(ev.data.state);
      render();
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && window.parent !== window) {
      ev.preventDefault();
      window.parent.postMessage({ type: "demo-close" }, window.location.origin);
    }
  });

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function badgeClass(verdict) {
    if (verdict === "BLOCKED") return "badge block";
    if (verdict === "SINKHOLED") return "badge sink";
    return "badge ok";
  }

  function render() {
    var root = document.getElementById("app");
    if (!root) return;
    var focusedControl = root.contains(document.activeElement) ? document.activeElement.getAttribute("data-control") : null;
    root.textContent = "";

    // 1. Engine & Mode Header
    var top = el("section", "card");
    var head = el("div", "head");
    var titleBox = el("div");
    titleBox.appendChild(el("h1", "", "Glassgate Web Inspector (Simulated)"));
    titleBox.appendChild(el("div", "sub", "Bound 127.0.0.1:8090 · Status: " + (state.running ? "Running" : "Stopped") + " · Mode: " + state.mode.toUpperCase()));
    head.appendChild(titleBox);

    var controls = el("div", "row");
    ["proxy", "transparent", "portal"].forEach(function (m) {
      var b = el("button", state.running && state.mode === m ? "btn btn-accent" : "btn", m.toUpperCase());
      b.type = "button";
      b.setAttribute("data-control", m);
      b.addEventListener("click", function () {
        state.running = true;
        state.mode = m;
        state.logs.push("[panel] Switched routing mode -> " + m.toUpperCase());
        saveState();
        render();
      });
      controls.appendChild(b);
    });
    var stopBtn = el("button", state.running ? "btn btn-crit" : "btn btn-accent", state.running ? "Stop Proxy" : "Start Proxy");
    stopBtn.type = "button";
    stopBtn.setAttribute("data-control", "toggle-proxy");
    stopBtn.addEventListener("click", function () {
      state.running = !state.running;
      if (!state.running) state.mode = "off";
      else if (state.mode === "off") state.mode = "proxy";
      state.logs.push(state.running ? "[panel] Started proxy listeners" : "[panel] Stopped proxy (fail-open)");
      saveState();
      render();
    });
    controls.appendChild(stopBtn);
    head.appendChild(controls);
    top.appendChild(head);
    root.appendChild(top);

    // 2. Live Traffic Flows Table
    var flowsCard = el("section", "card");
    var fHead = el("div", "head");
    fHead.appendChild(el("h2", "", "Live L7 Flows"));
    var simBtn = el("button", "btn btn-accent", "Simulate Blocked Request");
    simBtn.type = "button";
    simBtn.setAttribute("data-control", "sample-request");
    simBtn.addEventListener("click", function () {
      state.flows.unshift({
        id: "f-" + (105 + state.flows.length),
        proc: "node",
        host: "api.example.org",
        method: "POST",
        path: "/ingest",
        verdict: "BLOCKED",
        proto: "HTTP/2"
      });
      state.logs.push("[panel] Intercepted & blocked POST api.example.org/ingest (403)");
      saveState();
      render();
    });
    fHead.appendChild(simBtn);
    flowsCard.appendChild(fHead);

    var tbl = el("table");
    var thead = el("thead");
    var hr = el("tr");
    ["ID", "Process", "Method", "Host & Path", "Proto", "Verdict"].forEach(function (h) { hr.appendChild(el("th", "", h)); });
    thead.appendChild(hr);
    tbl.appendChild(thead);
    var tbody = el("tbody");
    (state.flows || []).slice(0, 6).forEach(function (fl) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono", fl.id));
      tr.appendChild(el("td", "mono", fl.proc));
      tr.appendChild(el("td", "mono", fl.method));
      tr.appendChild(el("td", "mono", fl.host + fl.path));
      tr.appendChild(el("td", "mono", fl.proto));
      var tdV = el("td");
      tdV.appendChild(el("span", badgeClass(fl.verdict), fl.verdict));
      tr.appendChild(tdV);
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    var tableRegion = el("div", "table-region");
    tableRegion.setAttribute("role", "region");
    tableRegion.setAttribute("aria-label", "Sample flows table");
    tableRegion.tabIndex = 0;
    tableRegion.appendChild(tbl);
    flowsCard.appendChild(tableRegion);
    root.appendChild(flowsCard);

    // 3. Find & Block Rules + Fixtures
    var rulesCard = el("section", "card");
    var rHead = el("div", "head");
    rHead.appendChild(el("h2", "", "Find & Block Rules (" + (state.blockRules || []).length + ") · Templates: " + (state.fixturesApplied || []).join(", ")));
    var addRuleBtn = el("button", "btn", "+ Add URI+Body Block Rule");
    addRuleBtn.type = "button";
    addRuleBtn.setAttribute("data-control", "add-rule");
    addRuleBtn.addEventListener("click", function () {
      state.blockRules.unshift({
        id: "rw-" + (state.blockRules.length + 1),
        name: "Block Sample Token",
        action: "block",
        part: "uri,body",
        pattern: "TEST_SECRET_[0-9]+",
        enabled: true,
        hits: 0
      });
      state.logs.push("[panel] Added Find & Block rule 'Block Sample Token'");
      saveState();
      render();
    });
    rHead.appendChild(addRuleBtn);
    rulesCard.appendChild(rHead);

    (state.blockRules || []).slice(0, 4).forEach(function (r) {
      var row = el("div", "row");
      row.appendChild(el("span", "badge block", r.action.toUpperCase()));
      row.appendChild(el("strong", "", r.name));
      row.appendChild(el("span", "mono sub", "part=" + r.part + " · pattern=" + r.pattern));
      rulesCard.appendChild(row);
    });
    root.appendChild(rulesCard);

    // 4. Activity Log
    var logCard = el("section", "card");
    logCard.appendChild(el("h2", "", "Activity Log (synced with terminal)"));
    var box = el("div", "logs");
    (state.logs || []).slice(-10).forEach(function (line) { box.appendChild(el("div", "", line)); });
    logCard.appendChild(box);
    root.appendChild(logCard);
    if (focusedControl) {
      var replacement = Array.prototype.find.call(root.querySelectorAll("[data-control]"), function (node) {
        return node.getAttribute("data-control") === focusedControl;
      });
      if (replacement) replacement.focus({ preventScroll: true });
    }
  }

  render();
})();
