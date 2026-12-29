/* Scripted CLI simulator + synced modal Web Inspector preview.
   Safe DOM construction only (createElement/textContent), zero network calls. */
(function () {
  "use strict";

  var STORAGE_KEY = "glassgate-demo-state-v1";
  var PREVIEW_HREF = "./preview-demo/index.html";
  var CLI = "ggate";

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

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
      logs: [
        "[ggate] Transparent nftables table 'glassgate' active (UDP:443 QUIC blocked, IPv6 TCP reset)",
        "[ggate] Web Inspector listening on http://127.0.0.1:8090 (Bearer auth)"
      ]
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
  var modalRef = null;

  function saveState() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); } catch (e) { /* ignore */ }
    if (modalRef && modalRef.frame && modalRef.frame.contentWindow) {
      try { modalRef.frame.contentWindow.postMessage({ type: "demo-state", state: state }, window.location.origin || "*"); } catch (e) { /* ignore */ }
    }
    updateStatus();
  }

  function cleanUpModal(modal) {
    if (!modalRef || modalRef.modal !== modal) return;
    var opener = modalRef.opener;
    modalRef = null;
    modal.remove();
    document.body.classList.remove("has-window");
    if (opener && opener.isConnected) opener.focus();
  }

  function closeModal() {
    if (!modalRef) return;
    var modal = modalRef.modal;
    if (modal.open) modal.close();
    cleanUpModal(modal);
  }

  function openModal(opener) {
    closeModal();
    saveState();
    var modal = el("dialog", "win win-browser");
    modal.setAttribute("aria-label", "Glassgate Web Inspector Preview");
    if (typeof modal.showModal !== "function") {
      window.location.assign(PREVIEW_HREF);
      return;
    }

    var bar = el("div", "win-bar");
    var id = el("div", "win-id");
    id.appendChild(el("span", "win-dot"));
    id.appendChild(el("span", "win-title", "Glassgate Web Inspector"));
    id.appendChild(el("span", "win-address", "http://127.0.0.1:8090 (offline simulation)"));
    bar.appendChild(id);

    var tools = el("div", "win-tools");
    var newTab = el("a", "win-btn", "Open in new tab");
    newTab.href = PREVIEW_HREF;
    newTab.target = "_blank";
    newTab.rel = "noopener";
    tools.appendChild(newTab);

    var close = el("button", "win-btn win-close", "×");
    close.type = "button";
    close.setAttribute("aria-label", "Close preview");
    close.addEventListener("click", closeModal);
    tools.appendChild(close);
    bar.appendChild(tools);
    modal.appendChild(bar);

    var body = el("div", "win-body");
    var frame = document.createElement("iframe");
    frame.className = "win-frame";
    frame.src = PREVIEW_HREF;
    frame.title = "Glassgate Web Inspector preview";
    body.appendChild(frame);
    modal.appendChild(body);
    modal.addEventListener("close", function () { cleanUpModal(modal); });
    modal.addEventListener("click", function (ev) {
      if (ev.target !== modal) return;
      var rect = modal.getBoundingClientRect();
      if (ev.clientX < rect.left || ev.clientX > rect.right ||
          ev.clientY < rect.top || ev.clientY > rect.bottom) closeModal();
    });
    document.body.appendChild(modal);
    modalRef = { modal: modal, frame: frame, opener: opener || null };
    modal.showModal();
    document.body.classList.add("has-window");
    close.focus();
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-open-panel]"), function (b) {
    b.addEventListener("click", function (ev) {
      ev.preventDefault();
      openModal(b);
    });
  });

  var logEl = document.getElementById("term-log");
  var input = document.getElementById("term-cmd");
  var sendBtn = document.getElementById("term-run");
  var clearBtn = document.getElementById("term-clear");
  var statusEl = document.getElementById("term-status");
  var dotEl = document.getElementById("term-dot");
  if (!logEl || !input) return;

  function updateStatus() {
    if (statusEl) {
      statusEl.textContent = state.running ? "running · " + state.mode.toUpperCase() : "stopped";
      statusEl.classList.toggle("is-off", !state.running);
    }
    if (dotEl) dotEl.classList.toggle("is-off", !state.running);
  }

  function appendRow(kind, text) {
    var row = el("div", "term-row term-" + kind);
    if (kind === "cmd") {
      row.appendChild(el("span", "term-ps1", "$"));
      row.appendChild(el("span", "", text));
    } else {
      row.appendChild(el("span", "", text));
    }
    logEl.appendChild(row);
    logEl.scrollTop = logEl.scrollHeight;
  }

  function pushLog(msg) {
    state.logs.push(msg);
    if (state.logs.length > 24) state.logs = state.logs.slice(-24);
  }

  function runCommand(raw) {
    var cmd = (raw || "").trim();
    if (!cmd) return;
    if (cmd === "clear") { logEl.textContent = ""; return; }
    appendRow("cmd", cmd);

    var norm = cmd.replace(/^glassgate\s+/, "ggate ");

    if (norm === "ggate panel" || norm === "panel") {
      appendRow("good", "[ggate] Opening Web Inspector preview (http://127.0.0.1:8090)...");
      openModal(input);
    } else if (norm === "ggate start -d" || norm === "ggate start" || norm === "start") {
      state.running = true;
      pushLog("[ggate] Proxy (:8080, :1080, :8443) and Web UI (:8090) started");
      saveState();
      appendRow("good", "Glassgate running · Web UI http://127.0.0.1:8090 · HTTP :8080 · SOCKS5 :1080");
    } else if (norm === "ggate stop" || norm === "stop") {
      state.running = false;
      state.mode = "off";
      pushLog("[ggate] Transparent rules cleared (fail-open); listeners stopped");
      saveState();
      appendRow("warn", "Stopped Glassgate cleanly (transparent rules removed).");
    } else if (norm.indexOf("ggate mode ") === 0) {
      var target = norm.slice("ggate mode ".length).trim().split(/\s+/)[0] || "transparent";
      if (target !== "off" && target !== "proxy" && target !== "transparent" && target !== "portal") {
        appendRow("warn", "Expected mode: off | proxy | transparent | portal");
        return;
      }
      state.running = true;
      state.mode = target;
      pushLog("[ggate] Routing mode -> " + target.toUpperCase());
      saveState();
      if (target === "transparent") {
        appendRow("good", "Routing mode: TRANSPARENT (nftables table=glassgate, UDP:443 QUIC blocked, IPv6 reset, Alt-Svc stripped)");
      } else {
        appendRow("good", "Routing mode: " + target.toUpperCase());
      }
    } else if (norm.indexOf("ggate rewrites add") === 0) {
      var ruleName = "Block API Key Pattern";
      state.blockRules.unshift({
        id: "rw-" + (state.blockRules.length + 1),
        name: ruleName,
        action: "block",
        part: "uri,body",
        pattern: "KEY_LIVE_[A-Z0-9]{8}",
        enabled: true,
        hits: 0
      });
      state.flows.unshift({
        id: "f-" + (105 + state.flows.length),
        proc: "python",
        host: "api.example.org",
        method: "POST",
        path: "/v1/events",
        verdict: "BLOCKED",
        proto: "HTTP/2"
      });
      pushLog("[ggate] Added Find & Block rule '" + ruleName + "' (part=uri,body) and live-reloaded daemon");
      saveState();
      appendRow("good", "Added Find & Block rule '" + ruleName + "' -> HTTP 403 on URI/body match (live-reloaded).");
    } else if (norm.indexOf("ggate fixtures apply") === 0 || norm.indexOf("ggate templates apply") === 0) {
      if (state.fixturesApplied.indexOf("all-learned-telemetry") === -1) state.fixturesApplied.push("all-learned-telemetry");
      state.flows.unshift({
        id: "f-" + (105 + state.flows.length),
        proc: "agent-cli",
        host: "ab.chatgpt.com",
        method: "POST",
        path: "/otlp/v1/metrics",
        verdict: "SINKHOLED",
        proto: "OTLP"
      });
      pushLog("[ggate] Applied egress template 'all-learned-telemetry' (deduplicated)");
      saveState();
      appendRow("good", "Merged template 'all-learned-telemetry' into egress.yaml (0 duplicates) and live-reloaded.");
    } else if (norm === "ggate dissectors list") {
      appendRow("note", "Dissectors (10 core active + optional plugins in plugins/dissectors/): clearcut [ON], otlp_telemetry [ON], connect_rpc [ON], llm_api [ON], google_checkin [ON], google_rpc [ON], ws_frames [ON], oauth_jwt [ON], form_git [ON], generic [ON]");
    } else if (norm === "ggate templates list") {
      appendRow("note", "Templates (templates/egress/): ai-coding-clis | ide-crash-analytics | all-learned-telemetry (+ loadable plugins in plugins/templates/egress/)");
    } else if (norm.indexOf("ggate vault protect") === 0) {
      appendRow("good", "Simulated File Vault: protected ./secrets (mode=rw, backend=host_0700 or on-volume ChaCha20-Poly1305 AEAD). Run 'ggate vault panel' (:8091) or 'ggate vault watch' (headless).");
    } else if (norm.indexOf("ggate vault") === 0) {
      appendRow("note", "File Vault (CLI/elevated only, blocked over /mcp): protect <path> | unprotect <id> | start -d | panel | watch | list | decide | rules | audit");
    } else if (norm === "ggate token mcp") {
      appendRow("note", '{"mcpServers":{"glassgate":{"type":"http","url":"http://127.0.0.1:8090/mcp","headers":{"Authorization":"Bearer <from-ggate-token-show---raw>"}}}}');
    } else if (norm === "ggate doctor") {
      appendRow("good", "[PASS] binary_caps: cap_net_admin+eip present on ~/.local/bin/glassgate");
      appendRow("good", "[PASS] ca_trust: Root CA trusted (AKI enabled, OS + NSS stores synced)");
      appendRow("good", "[PASS] mcp_isolation: host firewall, CA, systemd, and token rotation CLI-only");
      appendRow("good", "[PASS] dlp_catalog: 12 built-in + custom detectors compiled (0 rejected)");
    } else if (norm === "help") {
      appendRow("note", "Commands: ggate panel | ggate mode transparent|proxy|off | ggate vault protect ./secrets | ggate templates list|apply all-learned-telemetry | ggate dissectors list | ggate rewrites add --block | ggate token mcp | ggate doctor | clear");
    } else {
      appendRow("warn", "Simulated shell supports sample commands. Type 'help' or click a chip below.");
    }
  }

  window.addEventListener("message", function (ev) {
    if (ev.origin !== window.location.origin) return;
    if (!modalRef || ev.source !== modalRef.frame.contentWindow) return;
    if (ev.data && ev.data.type === "demo-close") { closeModal(); return; }
    if (ev.data && ev.data.type === "demo-state" && ev.data.state) {
      state = validatedState(ev.data.state);
      updateStatus();
      appendRow("note", "[inspector -> terminal] synced (" + (state.running ? "running · " + state.mode : "stopped") + ", rules=" + state.blockRules.length + ")");
    }
  });

  input.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") { ev.preventDefault(); var v = input.value; input.value = ""; runCommand(v); }
  });
  if (sendBtn) sendBtn.addEventListener("click", function () { var v = input.value; input.value = ""; runCommand(v || "help"); });
  if (clearBtn) clearBtn.addEventListener("click", function () { logEl.textContent = ""; });
  Array.prototype.forEach.call(document.querySelectorAll(".scenario-chip[data-cmd]"), function (chip) {
    chip.addEventListener("click", function () { runCommand(chip.getAttribute("data-cmd")); });
  });

  updateStatus();
  appendRow("note", "Simulated Glassgate CLI ready. Try 'ggate mode transparent', 'ggate rewrites add --block', or 'ggate panel'.");
})();
