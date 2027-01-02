(() => {
  "use strict";

  // SECURITY INVARIANT: sessionToken lives ONLY in this closure — NEVER in localStorage,
  // sessionStorage, cookies, global window properties, or URL query parameters.
  let sessionToken = null;
  let ws = null;
  let state = {
    status: null,
    pending: [],
    leases: [],
    rules: [],
    audit: [],
  };

  const authScreen = document.getElementById("vault-auth-screen");
  const mainShell = document.getElementById("vault-main");
  const bootInput = document.getElementById("boot-token-input");
  const bootBtn = document.getElementById("btn-boot-exchange");
  const bootErr = document.getElementById("boot-error");
  const pinBar = document.getElementById("pin-bar");
  const pinInput = document.getElementById("confirm-pin-input");
  const toastLine = document.getElementById("toast-line");
  const wsDot = document.getElementById("ws-dot");
  const wsLabel = document.getElementById("ws-label");
  const backendTag = document.getElementById("vault-backend-tag");

  function setToast(msg, isError) {
    toastLine.textContent = msg || "";
    toastLine.style.color = isError ? "var(--crit)" : "var(--accent)";
  }

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    opts.headers = Object.assign({}, opts.headers);
    if (sessionToken) {
      opts.headers["Authorization"] = "Bearer " + sessionToken;
    }
    if (opts.body && !opts.headers["Content-Type"]) {
      opts.headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg = data.message || data.error || ("HTTP " + resp.status);
      const err = new Error(msg);
      err.code = data.error || String(resp.status);
      throw err;
    }
    return data;
  }

  async function exchangeBootstrap(bootToken) {
    bootErr.textContent = "";
    const trimmed = (bootToken || "").trim();
    if (!trimmed) {
      bootErr.textContent = "Bootstrap token is required.";
      return;
    }
    try {
      const res = await fetch("/api/vault/session/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ bootstrap_token: trimmed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.session_token) {
        bootErr.textContent = data.message || "Invalid or expired bootstrap token.";
        return;
      }
      sessionToken = data.session_token;
      bootInput.value = "";
      authScreen.classList.add("hidden");
      mainShell.classList.remove("hidden");
      if (data.confirm_pin_required) {
        pinBar.classList.add("visible");
      }
      await refreshState();
      await connectWs();
    } catch (e) {
      bootErr.textContent = "Connection error: " + e.message;
    }
  }

  async function refreshState() {
    if (!sessionToken) return;
    try {
      const snap = await apiFetch("/api/vault/state");
      state = {
        status: snap.status || null,
        pending: snap.pending || [],
        leases: snap.leases || [],
        rules: snap.rules || [],
        audit: snap.audit || [],
      };
      renderAll();
    } catch (e) {
      setToast("Failed to load vault state: " + e.message, true);
    }
  }

  async function connectWs() {
    if (!sessionToken) return;
    if (ws) {
      try { ws.close(); } catch (err) { console.debug("[vault] ws close", err); }
      ws = null;
    }
    try {
      // Request a 10-second single-use WS ticket so sessionToken NEVER appears in any URL.
      const ticketRes = await apiFetch("/api/vault/ws-ticket", { method: "POST" });
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = proto + "//" + window.location.host + "/ws/vault?ticket=" + encodeURIComponent(ticketRes.ticket);
      const sock = new WebSocket(wsUrl);
      ws = sock;
      sock.onopen = () => {
        if (ws !== sock) return;
        wsDot.classList.add("live");
        wsLabel.textContent = "Live WebSocket";
      };
      sock.onmessage = (ev) => {
        if (ws !== sock) return;
        try {
          const msg = JSON.parse(ev.data);
          handleWsMessage(msg);
        } catch (err) { console.debug("[vault] ws frame parse", err); }
      };
      sock.onclose = () => {
        if (ws !== sock) return;
        wsDot.classList.remove("live");
        wsLabel.textContent = "Reconnecting...";
        if (sessionToken) {
          setTimeout(() => { if (ws === sock) connectWs(); }, 2000);
        }
      };
    } catch (e) {
      wsDot.classList.remove("live");
      wsLabel.textContent = "Disconnected";
    }
  }

  function handleWsMessage(msg) {
    if (!msg || !msg.type) return;
    if (msg.type === "snapshot") {
      state = {
        status: msg.status || state.status,
        pending: msg.pending || [],
        leases: msg.leases || [],
        rules: msg.rules || [],
        audit: msg.audit || [],
      };
      renderAll();
      return;
    }
    if (msg.type === "pending_added" && msg.request) {
      state.pending = state.pending.filter((r) => r.id !== msg.request.id);
      state.pending.push(msg.request);
      notifyPending(msg.request);
      renderPending();
      renderKpis();
      return;
    }
    if (msg.type === "pending_resolved" && msg.id) {
      state.pending = state.pending.filter((r) => r.id !== msg.id);
      renderPending();
      renderKpis();
      return;
    }
    if (msg.type === "lease_added" && msg.lease) {
      state.leases.push(msg.lease);
      renderLeases();
      renderKpis();
      return;
    }
    if (msg.type === "lease_removed" && msg.id) {
      state.leases = state.leases.filter((l) => l.id !== msg.id);
      renderLeases();
      renderKpis();
      return;
    }
    if (msg.type === "rule_added" && msg.rule) {
      state.rules = state.rules.filter((r) => r.id !== msg.rule.id);
      state.rules.push(msg.rule);
      renderRules();
      renderKpis();
      return;
    }
    if (msg.type === "rule_removed" && msg.id) {
      state.rules = state.rules.filter((r) => r.id !== msg.id);
      renderRules();
      renderKpis();
      return;
    }
    if (msg.type === "audit_recorded" && msg.entry) {
      state.audit.unshift(msg.entry);
      if (state.audit.length > 200) state.audit.length = 200;
      renderAudit();
      return;
    }
    if (msg.type === "vaults_updated") {
      refreshState();
    }
  }

  function notifyPending(req) {
    if ("Notification" in window && Notification.permission === "granted") {
      try {
        new Notification("Glasstap File Vault Approval Needed", {
          body: req.op + " " + req.rel_path + " by " + req.caller_chain,
        });
      } catch (err) { console.debug("[vault] notification", err); }
    }
  }

  async function decide(reqId, decision, leaseSecs, forceInterpreter) {
    const pin = pinInput ? pinInput.value.trim() : "";
    try {
      const res = await apiFetch("/api/vault/requests/" + encodeURIComponent(reqId) + "/decide", {
        method: "POST",
        body: JSON.stringify({
          decision,
          lease_secs: leaseSecs || null,
          pin: pin || null,
          force_interpreter: !!forceInterpreter,
        }),
      });
      setToast("Decision recorded for " + reqId + " (" + res.outcome + ")", false);
    } catch (e) {
      setToast("Decision rejected: " + e.message, true);
    }
  }

  function renderKpis() {
    document.getElementById("kpi-pending").textContent = String(state.pending.length);
    const vaults = (state.status && state.status.vaults) || [];
    document.getElementById("kpi-vaults").textContent = String(vaults.length);
    document.getElementById("kpi-leases").textContent = String(state.leases.length);
    document.getElementById("kpi-rules").textContent = String(state.rules.length);
    if (state.status) {
      backendTag.textContent = "backend=" + state.status.backend + " · pid=" + state.status.pid;
      if (state.status.confirm_pin_required) {
        pinBar.classList.add("visible");
      }
    }
  }

  function renderPending() {
    const host = document.getElementById("pending-container");
    clearEl(host);
    if (!state.pending.length) {
      host.appendChild(el("p", { style: "margin:4px 0;opacity:.7;font-size:13px;" }, "No pending file access requests. All vaulted paths are fail-closed."));
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    for (const req of state.pending) {
      const hasDlp = Array.isArray(req.dlp_tags) && req.dlp_tags.length > 0;
      const card = el("div", {
        className: "pending-card" + (hasDlp ? " dlp-high" : ""),
        "data-req-id": req.id,
      });

      const head = el("div", { className: "pending-head" });
      const left = el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap;" });
      left.appendChild(el("span", { className: "op-pill op-" + String(req.op).toLowerCase() }, req.op));
      left.appendChild(el("strong", { className: "mono" }, req.vault_name + " / " + req.rel_path));
      if (hasDlp) {
        for (const tag of req.dlp_tags) {
          left.appendChild(el("span", { className: "dlp-pill" }, "DLP: " + tag));
        }
      }
      head.appendChild(left);

      const rem = Math.max(0, (req.expires_at_epoch || 0) - nowSec);
      const timer = el("span", {
        className: "mono",
        "data-expires-at": String(req.expires_at_epoch || 0),
        style: "font-size:12px;color:var(--warn);",
      }, "Expires in " + rem + "s");
      head.appendChild(timer);
      card.appendChild(head);

      const grid = el("div", { className: "meta-grid" });
      const addMeta = (label, value, isMono) => {
        const box = el("div");
        box.appendChild(el("div", { className: "meta-label" }, label));
        box.appendChild(el("div", isMono ? { className: "mono" } : null, value));
        grid.appendChild(box);
      };
      addMeta("Process Tree", req.caller_chain + " (pid=" + req.caller.pid + ", uid=" + req.caller.uid + ")", true);
      addMeta("Attribution", req.caller.attribution || "unknown", false);
      addMeta("Executable", req.caller.exe_path || "(unknown)", true);
      addMeta("Binary SHA-256", req.caller.exe_sha256 ? req.caller.exe_sha256.slice(0, 24) + "..." : "(unverified)", true);
      card.appendChild(grid);

      let forceCheck = null;
      if (req.is_interpreter) {
        const warnRow = el("label", { style: "display:flex;align-items:center;gap:6px;font-size:12px;color:var(--warn);margin-top:4px;" });
        forceCheck = el("input", { type: "checkbox" });
        warnRow.appendChild(forceCheck);
        warnRow.appendChild(el("span", null, "General-purpose interpreter detected — check to explicitly override guard for 'Always Allow'"));
        card.appendChild(warnRow);
      }

      const actions = el("div", { className: "action-row" });
      const bAllow = el("button", { className: "btn-v btn-allow", type: "button" }, "Allow Once");
      bAllow.onclick = () => decide(req.id, "allow_once", null, false);
      const bLease = el("button", { className: "btn-v btn-lease", type: "button" }, "Allow 5 min Lease");
      bLease.onclick = () => decide(req.id, "allow_lease", 300, false);
      const bDeny = el("button", { className: "btn-v btn-deny", type: "button" }, "Deny Once");
      bDeny.onclick = () => decide(req.id, "deny_once", null, false);
      const bRuleAllow = el("button", { className: "btn-v btn-rule", type: "button" }, "Always Allow (SHA-256)");
      bRuleAllow.disabled = !req.caller.exe_sha256;
      bRuleAllow.onclick = () => decide(req.id, "allow_always", null, forceCheck ? forceCheck.checked : false);
      const bRuleDeny = el("button", { className: "btn-v btn-deny", type: "button" }, "Always Deny");
      bRuleDeny.disabled = !req.caller.exe_sha256;
      bRuleDeny.onclick = () => decide(req.id, "deny_always", null, false);

      actions.appendChild(bAllow);
      actions.appendChild(bLease);
      actions.appendChild(bDeny);
      actions.appendChild(bRuleAllow);
      actions.appendChild(bRuleDeny);
      card.appendChild(actions);

      host.appendChild(card);
    }
  }

  function renderVaults() {
    const tbody = document.getElementById("vaults-tbody");
    clearEl(tbody);
    const vaults = (state.status && state.status.vaults) || [];
    if (!vaults.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "8", style: "opacity:.7;" }, "No protected vaults registered."));
      tbody.appendChild(tr);
      return;
    }
    for (const v of vaults) {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, v.id));
      tr.appendChild(el("td", null, v.name));
      tr.appendChild(el("td", null, v.target_kind || "folder"));
      tr.appendChild(el("td", null, v.mode + (v.hide_names ? " + hide-names" : "")));
      tr.appendChild(el("td", null, v.storage_backend || "host_0700"));
      tr.appendChild(el("td", null, v.fs_type || "-"));
      tr.appendChild(el("td", { style: v.mounted ? "color:var(--good);" : "color:var(--warn);" }, v.mounted ? "Mounted" : "Locked"));
      tr.appendChild(el("td", { className: "mono" }, v.logical_path || v.mount_path));
      tbody.appendChild(tr);
    }
  }

  function renderLeases() {
    const tbody = document.getElementById("leases-tbody");
    clearEl(tbody);
    if (!state.leases.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "7", style: "opacity:.7;" }, "No active ephemeral leases."));
      tbody.appendChild(tr);
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    for (const l of state.leases) {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, l.id));
      tr.appendChild(el("td", null, l.vault_name));
      tr.appendChild(el("td", { className: "mono" }, l.rel_path));
      tr.appendChild(el("td", null, l.op));
      tr.appendChild(el("td", { className: "mono" }, l.caller_chain));
      tr.appendChild(el("td", { className: "mono", "data-expires-at": String(l.expires_at_epoch || 0) }, Math.max(0, (l.expires_at_epoch || 0) - nowSec) + "s"));
      const actTd = el("td");
      const btn = el("button", { className: "btn-v btn-deny", type: "button" }, "Revoke");
      btn.onclick = async () => {
        try {
          await apiFetch("/api/vault/leases/" + encodeURIComponent(l.id), { method: "DELETE" });
          setToast("Revoked lease " + l.id, false);
        } catch (e) {
          setToast("Revoke failed: " + e.message, true);
        }
      };
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderRules() {
    const tbody = document.getElementById("rules-tbody");
    clearEl(tbody);
    if (!state.rules.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "7", style: "opacity:.7;" }, "No persistent SHA-256 rules."));
      tbody.appendChild(tr);
      return;
    }
    for (const r of state.rules) {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, r.id));
      tr.appendChild(el("td", { style: r.decision === "allow" ? "color:var(--good);" : "color:var(--crit);" }, r.decision));
      tr.appendChild(el("td", null, r.op));
      tr.appendChild(el("td", { className: "mono" }, r.rel_path));
      tr.appendChild(el("td", { className: "mono" }, r.exe_path));
      tr.appendChild(el("td", { className: "mono" }, (r.exe_sha256 || "").slice(0, 16) + "..."));
      const actTd = el("td");
      const btn = el("button", { className: "btn-v btn-deny", type: "button" }, "Remove");
      btn.onclick = async () => {
        try {
          await apiFetch("/api/vault/rules/" + encodeURIComponent(r.id), { method: "DELETE" });
          setToast("Removed rule " + r.id, false);
        } catch (e) {
          setToast("Remove failed: " + e.message, true);
        }
      };
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderAudit() {
    const tbody = document.getElementById("audit-tbody");
    clearEl(tbody);
    if (!state.audit.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "7", style: "opacity:.7;" }, "No audit events recorded yet."));
      tbody.appendChild(tr);
      return;
    }
    for (const a of state.audit.slice(0, 100)) {
      const tr = el("tr");
      tr.appendChild(el("td", { className: "mono" }, (a.timestamp || "").replace("T", " ").slice(0, 19)));
      tr.appendChild(el("td", null, a.outcome));
      tr.appendChild(el("td", null, a.op));
      tr.appendChild(el("td", { className: "mono" }, a.vault_name + " / " + a.rel_path));
      tr.appendChild(el("td", { className: "mono" }, a.caller_chain + " (pid=" + a.caller_pid + ")"));
      tr.appendChild(el("td", null, (a.dlp_tags && a.dlp_tags.length) ? a.dlp_tags.join(", ") : "-"));
      tr.appendChild(el("td", null, a.actor));
      tbody.appendChild(tr);
    }
  }

  function renderAll() {
    renderKpis();
    renderPending();
    renderVaults();
    renderLeases();
    renderRules();
    renderAudit();
  }

  // Non-destructive 1s countdown ticker (never rebuilds DOM or steals PIN input focus).
  setInterval(() => {
    const nowSec = Math.floor(Date.now() / 1000);
    document.querySelectorAll("[data-expires-at]").forEach((node) => {
      const exp = parseInt(node.getAttribute("data-expires-at") || "0", 10);
      const rem = Math.max(0, exp - nowSec);
      node.textContent = node.tagName === "SPAN" ? ("Expires in " + rem + "s") : (rem + "s");
    });
  }, 1000);

  bootBtn.addEventListener("click", () => exchangeBootstrap(bootInput.value));
  bootInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") exchangeBootstrap(bootInput.value);
  });
  document.getElementById("btn-refresh").addEventListener("click", refreshState);
  document.getElementById("btn-notify").addEventListener("click", async () => {
    if (!("Notification" in window)) {
      setToast("Browser notifications unsupported in this browser.", true);
      return;
    }
    const perm = await Notification.requestPermission();
    setToast("Notification permission: " + perm, perm !== "granted");
  });

  // Immediately consume `#vault_token=<boot>` from location.hash and scrub the URL before any fetch.
  const rawHash = window.location.hash || "";
  if (rawHash.startsWith("#vault_token=")) {
    const boot = decodeURIComponent(rawHash.slice("#vault_token=".length));
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    } catch (_) {
      window.location.hash = "";
    }
    exchangeBootstrap(boot);
  }
})();
