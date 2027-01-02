(() => {
  'use strict';

  const TOKEN_KEY = 'glasstap_token';
  const THEME_KEY = 'glasstap_theme';
  const SCALE_KEY = 'glasstap_scale';
  const SB_COLLAPSED_KEY = 'glasstap_sb_collapsed';

  const VIEW_META = {
    live: {
      title: 'Live Traffic',
      sub: 'Real-time L7 HTTP/HTTPS, gRPC & WebSocket flow capture and inspection',
      key: '1',
    },
    endpoints: {
      title: 'Endpoints',
      sub: 'Aggregated process-to-domain egress footprint, volume & policy actions',
      key: '2',
    },
    decisions: {
      title: 'AI Decisions',
      sub: 'Async semantic decision rules (glasstap.decision v1) & triage queue',
      key: '3',
    },
    pcap: {
      title: 'PCAP Captures',
      sub: 'Wireshark-compatible session recorder & sharkd protocol tree inspector',
      key: '4',
    },
    vault: {
      title: 'File Vault',
      sub: 'Protected local files & folders, opaque-UID protection picker & read-only audit trail',
      key: '0',
    },
    policy: {
      title: 'Policy & Guard',
      sub: 'Fail-closed egress.yaml rules, TLS SNI bypass, fingerprints & DLP catalog',
      key: '5',
    },
    rewrites: {
      title: 'Match & Act',
      sub: 'In-flight protocol-aware header, path & payload rewriting with live hits',
      key: '6',
    },
    dissectors: {
      title: 'Dissectors',
      sub: 'Built-in protocol decoders, optional plugins, Wireshark playground & custom rules',
      key: '7',
    },
    control: {
      title: 'Control Center',
      sub: 'Proxy engine, Root CA trust, routing modes, DNS sinkhole, AI engines & doctor',
      key: '8',
    },
    about: {
      title: 'About & Updates',
      sub: 'Build metadata, configuration paths, release checks & changelog',
      key: '9',
    },
  };

  const SUN_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
  const MOON_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

  const MANIFEST_KIND_TIPS = {
    system_ca: {
      title: 'System Root CA Trust (system_ca)',
      body: 'This means Glasstap installed its local Root CA certificate into your host trust store (/usr/local/share/ca-certificates) so CLI tools and OS libraries trust inspected HTTPS connections. Completely reversible via "Untrust CA" or "gtap uninstall".',
    },
    browser_ca: {
      title: 'Browser NSS Root CA Trust (browser_ca)',
      body: 'Glasstap imported its local Root CA into this browser NSS certificate database (cert9.db via certutil) so Chrome, Brave, Chromium, or Firefox trust inspected HTTPS traffic. Completely reversible via "Untrust CA" or "gtap uninstall".',
    },
    firewall: {
      title: 'Isolated Kernel Firewall Table (firewall)',
      body: 'An isolated nftables table (or iptables chain) used in Transparent mode to redirect TCP 80/443 to the local proxy. Never modifies UFW or firewalld, and is removed automatically on exit or via Rollback Runtime.',
    },
    binary: {
      title: 'Installed Binary (binary)',
      body: 'The compiled glasstap executable installed via "gtap install". Removed cleanly during "gtap uninstall".',
    },
    symlink: {
      title: 'CLI Alias Symlink (symlink)',
      body: 'Short command alias symlink (e.g. "gtap" -> "glasstap") so you can run shorter commands in your terminal.',
    },
    completion: {
      title: 'Shell Completion (completion)',
      body: 'Auto-completion script installed for Bash/Zsh/Fish tab completion.',
    },
    shell_block: {
      title: 'Shell Helper Block (shell_block)',
      body: 'Guarded alias block (# >>> glasstap >>>) added to ~/.bash_aliases. Removed cleanly without touching your other aliases.',
    },
    systemd_unit: {
      title: 'Systemd Service Unit (systemd_unit)',
      body: 'Background service unit file so Glasstap can run automatically on login or boot.',
    },
    polkit_policy: {
      title: 'Polkit Desktop Policy (polkit_policy)',
      body: 'Desktop authorization policy enabling native password prompts (pkexec) for privileged Control Center buttons without keeping root shells open.',
    },
    dns_container: {
      title: 'DNS Sidecar Container (dns_container)',
      body: 'Rootless Podman/Docker container running AdGuard Home or Pi-hole locally for Layer-2 DNS ad/tracker blocking.',
    },
    dns_route: {
      title: 'Host DNS Route (dns_route)',
      body: 'Active systemd-resolved interface DNS override pointing queries to the local DNS sinkhole. Reversible anytime via "Revert Host DNS" or "Captive Portal Safe-Pass".',
    },
    env_profile: {
      title: 'CA Tool Environment Profile (env_profile)',
      body: 'Shell profile / environment.d entry exporting SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, and REQUESTS_CA_BUNDLE so Node.js, Python, and CLI tools trust the local Root CA. Removed cleanly via Untrust CA or uninstall.',
    },
    launchd_plist: {
      title: 'macOS launchd Service (launchd_plist)',
      body: 'macOS LaunchAgent / LaunchDaemon plist enabling automatic background startup on login or boot. Removed cleanly via uninstall.',
    },
    openrc_service: {
      title: 'OpenRC Service Script (openrc_service)',
      body: 'Linux OpenRC init script (/etc/init.d/glasstap) for Alpine/Gentoo/Artix autostart. Removed cleanly via uninstall.',
    },
    runit_service: {
      title: 'runit Service Directory (runit_service)',
      body: 'Linux runit supervision directory (/etc/sv/glasstap) for Void/Artix autostart. Removed cleanly via uninstall.',
    },
    cron_job: {
      title: 'Cron @reboot Entry (cron_job)',
      body: 'Fallback @reboot user crontab entry enabling automatic startup on systems without systemd/launchd/OpenRC/runit. Removed cleanly via uninstall.',
    },
  };

  const state = {
    token: '',
    brand: { app_name: 'Glasstap', cli_alias: 'gtap', version: '0.1.0' },
    meta: null,
    activeTab: 'live',
    policySubtab: 'access',
    controlSubtab: 'engine',
    flows: [],
    flowSort: { key: 'ts_epoch', dir: -1 },
    epSort: { key: 'requests', dir: -1 },
    rewriteSort: { key: 'name', dir: 1 },
    endpoints: [],
    selectedFlowId: null,
    selectedFlow: null,
    activeSubtab: 'overview',
    paused: false,
    maskSecrets: false,
    proxyRunning: true,
    activeMode: 'proxy',
    ws: null,
    rewrites: [],
    rewriteTemplates: [],
    focusedBatchId: null,
    focusedRuleId: null,
    aiLiveFilter: {},
    aiHighlights: {},
    highlightedOnly: false,
    pcapHighlights: {},
    selectedPcapFrame: null,
    aiDrawerOpen: false,
    aiTools: [],
    aiChatHistory: [],
    aiChatMessages: [],
    semanticRules: [],
    semanticPresets: [],
    fingerprints: [],
    fingerprintPresets: [],
    dlpCatalog: [],
    flowAiOpen: false,
    flowAiCache: {},
    aiDecisions: [],
    pcapRecording: { active: false, packet_count: 0, file: null, rel_path: null, started_at: null },
    pcapPollTimer: null,
    dns: { running: false, provider: 'adguard', has_password: false, ui_url: '', container_managed: false },
    dnsPassRevealed: false,
    dnsPasswordCache: null,
    lastControlStatus: null,
    theme: 'dark',
    scale: 'm',
    mobileNavOpen: false,
    sidebarCollapsed: false,
  };

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };

  function toast(msg, kindOrErr = 'info') {
    const stack = $('toast-stack');
    const kind = kindOrErr === true ? 'crit'
      : (typeof kindOrErr === 'string' && ['good', 'warn', 'crit', 'info'].includes(kindOrErr) ? kindOrErr : 'info');
    if (stack) {
      const node = el('div', `toast toast-${kind}`, msg);
      stack.appendChild(node);
      while (stack.children.length > 5) stack.firstChild.remove();
      setTimeout(() => { node.remove(); }, 3400);
      return;
    }
    const t = $('toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.remove('hidden');
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => t.classList.add('hidden'), 2800);
  }

  async function copyText(str, label = 'Copied to clipboard') {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(str);
        toast(label);
        return;
      } catch {
        // Fall through to execCommand fallback if Clipboard API permission or gesture window failed
      }
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = str;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      if (ok) { toast(label); return; }
    } catch {}
    toast('Copy failed - select manually');
  }

  function fmtBytes(n) {
    if (!n || n <= 0) return '0 B';
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1048576).toFixed(2)} MB`;
  }

  function fmtTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso.slice(11, 19);
    return d.toTimeString().slice(0, 8);
  }

  function fmtDuration(startIso) {
    if (!startIso) return '00:00';
    const sec = Math.max(0, Math.floor((Date.now() - new Date(startIso).getTime()) / 1000));
    const mm = String(Math.floor(sec / 60)).padStart(2, '0');
    const ss = String(sec % 60).padStart(2, '0');
    return `${mm}:${ss}`;
  }

  function escHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function appendHighlighted(parent, text, query) {
    const str = String(text ?? '');
    const q = (query || '').trim();
    if (!q) {
      parent.appendChild(document.createTextNode(str));
      return;
    }
    // Highlight literal query text; never execute user-supplied regex on captured bodies.
    const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    let last = 0;
    let m;
    let safety = 0;
    while ((m = re.exec(str)) !== null && safety++ < 200) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      if (m.index > last) parent.appendChild(document.createTextNode(str.slice(last, m.index)));
      const mk = document.createElement('mark');
      mk.textContent = m[0];
      parent.appendChild(mk);
      last = m.index + m[0].length;
    }
    if (last < str.length) parent.appendChild(document.createTextNode(str.slice(last)));
  }

  function verdictBadge(v) {
    const cls = v === 'BLOCKED' ? 'badge badge-danger'
      : v === 'SINKHOLED' ? 'badge badge-purple'
      : (v === 'DLP_ALERT' || v === 'AUDIT_VIOLATION') ? 'badge badge-warn'
      : v === 'PASSTHROUGH' ? 'badge badge-primary'
      : v === 'ERROR' ? 'badge badge-danger'
      : 'badge badge-ok';
    return el('span', cls, v || 'ALLOWED');
  }

  /* ---------- Reusable Loading Spinner & Busy Banner Helpers ---------- */
  function setBannerBusy(bannerEl, msg) {
    if (!bannerEl) return;
    bannerEl.className = 'status-banner busy mt-12';
    bannerEl.textContent = '';
    bannerEl.append(el('span', 'spinner'), document.createTextNode(msg));
  }

  function markButtonStateUpdated(btn) {
    if (!btn) return;
    btn.dataset.stateRev = String(Number(btn.dataset.stateRev || '0') + 1);
  }

  async function withButtonLoading(btn, busyLabel, fn) {
    if (!btn) return fn();
    if (btn.dataset.busy === '1') return;
    btn.dataset.busy = '1';
    const origNodes = Array.from(btn.childNodes);
    const origDisabled = btn.disabled;
    const revBefore = Number(btn.dataset.stateRev || '0');
    btn.disabled = true;
    btn.textContent = '';
    btn.append(el('span', 'spinner'), document.createTextNode(busyLabel));
    try {
      return await fn();
    } finally {
      delete btn.dataset.busy;
      if (Number(btn.dataset.stateRev || '0') === revBefore) {
        btn.textContent = '';
        origNodes.forEach((n) => btn.appendChild(n));
        btn.disabled = origDisabled;
      }
    }
  }

  /* ---------- Reusable Tooltip / Info Popover (Hover + Click-to-Pin) ---------- */
  const tipState = { pinnedBtn: null, hoverTimer: null };

  function showTipFor(btn, pin) {
    const pop = $('tip-popover');
    const title = btn.dataset.tipTitle || btn.dataset.sbTipTitle || 'Info';
    const body = btn.dataset.tip || btn.dataset.tipInline || btn.dataset.sbTipBody || '';
    if (!body) return;
    $('tip-popover-title').textContent = title;
    $('tip-popover-body').textContent = body;
    pop.classList.remove('hidden');

    const rect = btn.getBoundingClientRect();
    const pw = pop.offsetWidth || 320;
    const ph = pop.offsetHeight || 100;
    const inSidebar = Boolean(btn.closest('#sidebar'));
    let left;
    let top;
    if (inSidebar && btn.id !== 'sidebar-collapse-btn') {
      left = rect.right + 10;
      top = rect.top + rect.height / 2 - ph / 2;
    } else {
      left = rect.left + rect.width / 2 - pw / 2;
      top = rect.bottom + 8;
    }
    if (left < 10) left = 10;
    if (left + pw > window.innerWidth - 10) left = window.innerWidth - pw - 10;
    if (top < 10) top = 10;
    if (top + ph > window.innerHeight - 10) top = Math.max(10, rect.top - ph - 8);
    pop.style.left = `${left}px`;
    pop.style.top = `${top}px`;

    if (pin) {
      if (tipState.pinnedBtn && tipState.pinnedBtn !== btn) {
        tipState.pinnedBtn.classList.remove('tip-pinned');
      }
      tipState.pinnedBtn = btn;
      btn.classList.add('tip-pinned');
      pop.classList.add('tip-pinned');
    } else {
      pop.classList.remove('tip-pinned');
    }
  }

  function hideTip(force) {
    if (tipState.pinnedBtn && !force) return;
    clearTimeout(tipState.hoverTimer);
    tipState.hoverTimer = null;
    if (tipState.pinnedBtn) {
      tipState.pinnedBtn.classList.remove('tip-pinned');
      tipState.pinnedBtn = null;
    }
    $('tip-popover').classList.remove('tip-pinned');
    $('tip-popover').classList.add('hidden');
  }

  function makeInfoTip(title, body) {
    const b = el('button', 'tip-btn', '?');
    b.type = 'button';
    b.dataset.tipTitle = title;
    b.dataset.tip = body;
    return b;
  }

  function initTooltips() {
    const pop = $('tip-popover');
    document.addEventListener('mouseover', (e) => {
      const btn = e.target.closest('.tip-btn, [data-tip-inline], [data-sb-tip-body]');
      if (!btn || tipState.pinnedBtn) return;
      const isSbNavOnly = btn.hasAttribute('data-sb-tip-body') && !btn.hasAttribute('data-tip-inline');
      const delay = isSbNavOnly ? (state.sidebarCollapsed ? 70 : 380) : (state.sidebarCollapsed && btn.closest('#sidebar') ? 70 : 140);
      clearTimeout(tipState.hoverTimer);
      tipState.hoverTimer = setTimeout(() => showTipFor(btn, false), delay);
    });
    document.addEventListener('mouseout', (e) => {
      const btn = e.target.closest('.tip-btn, [data-tip-inline], [data-sb-tip-body]');
      if (!btn) return;
      if (e.relatedTarget && btn.contains(e.relatedTarget)) return;
      clearTimeout(tipState.hoverTimer);
      if (!tipState.pinnedBtn) {
        tipState.hoverTimer = setTimeout(() => hideTip(false), 160);
      }
    });
    pop.addEventListener('mouseenter', () => clearTimeout(tipState.hoverTimer));
    pop.addEventListener('mouseleave', () => { if (!tipState.pinnedBtn) hideTip(false); });
    document.addEventListener('click', (e) => {
      const btn = e.target.closest('.tip-btn');
      if (btn) {
        e.stopPropagation();
        if (tipState.pinnedBtn === btn) hideTip(true);
        else showTipFor(btn, true);
        return;
      }
      if (!e.target.closest('#tip-popover')) hideTip(true);
    });
    $('tip-popover-close').onclick = () => hideTip(true);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hideTip(true); });
  }

  /* ---------- Reusable Resizable Split Panes (Horizontal & Vertical) ---------- */
  function initSplitters() {
    document.querySelectorAll('.splitter[data-splitter]').forEach((bar) => {
      const containerId = bar.dataset.splitter;
      const container = $(containerId);
      if (!container) return;
      const first = container.querySelector(':scope > .split-first');
      const isVert = container.classList.contains('split-v');
      const storageKey = `es_split_${containerId}`;
      const saved = parseFloat(localStorage.getItem(storageKey) || '');
      if (Number.isFinite(saved)) {
        first.style.flex = `0 0 ${Math.max(30, Math.min(70, saved))}%`;
      }

      bar.addEventListener('dblclick', () => {
        localStorage.removeItem(storageKey);
        first.style.flex = '';
      });

      bar.addEventListener('mousedown', (ev) => {
        ev.preventDefault();
        bar.classList.add('dragging');
        const rect = container.getBoundingClientRect();
        const onMove = (e) => {
          const ratio = isVert
            ? ((e.clientY - rect.top) / rect.height) * 100
            : ((e.clientX - rect.left) / rect.width) * 100;
          const clamped = Math.max(30, Math.min(70, ratio));
          first.style.flex = `0 0 ${clamped.toFixed(1)}%`;
          localStorage.setItem(storageKey, clamped.toFixed(1));
        };
        const onUp = () => {
          bar.classList.remove('dragging');
          window.removeEventListener('mousemove', onMove);
          window.removeEventListener('mouseup', onUp);
        };
        window.addEventListener('mousemove', onMove);
        window.addEventListener('mouseup', onUp);
      });
    });
    initAiDrawerResizer();
  }

  function initAiDrawerResizer() {
    const handle = $('ai-drawer-resizer');
    const drawer = $('ai-analyst-drawer');
    if (!handle || !drawer) return;
    const storageKey = 'es_ai_drawer_w';
    const clampWidth = (px) => {
      const frame = document.querySelector(".workspace-frame");
      const available = frame ? frame.getBoundingClientRect().width : window.innerWidth;
      const maxPx = Math.max(300, Math.min(640, Math.floor(available * 0.4)));
      return Math.max(300, Math.min(maxPx, Math.round(px)));
    };
    const saved = parseInt(localStorage.getItem(storageKey) || '', 10);
    if (!isNaN(saved) && saved >= 300) {
      drawer.style.width = `${clampWidth(saved)}px`;
    }
    handle.addEventListener('dblclick', () => {
      localStorage.removeItem(storageKey);
      drawer.style.width = '440px';
    });
    handle.addEventListener('pointerdown', (ev) => {
      ev.preventDefault();
      handle.classList.add('dragging');
      document.body.style.userSelect = 'none';
      document.body.style.cursor = 'col-resize';
      const startX = ev.clientX;
      const startW = drawer.getBoundingClientRect().width;
      const onMove = (e) => {
        const nextW = clampWidth(startW + (startX - e.clientX));
        drawer.style.width = `${nextW}px`;
        localStorage.setItem(storageKey, String(nextW));
      };
      const onUp = () => {
        handle.classList.remove('dragging');
        document.body.style.userSelect = '';
        document.body.style.cursor = '';
        window.removeEventListener('pointermove', onMove);
        window.removeEventListener('pointerup', onUp);
        window.removeEventListener('pointercancel', onUp);
      };
      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onUp);
      window.addEventListener('pointercancel', onUp);
    });
    window.addEventListener('resize', () => {
      const cur = parseInt(drawer.style.width || '', 10);
      if (!isNaN(cur) && cur > 0) drawer.style.width = `${clampWidth(cur)}px`;
    });
  }

  /* ---------- Reusable Lined Code Editor (YAML / JSON + Error Line Jump) ---------- */
  function highlightYamlLines(src, errorLine) {
    const lines = src.split('\n');
    return lines.map((line, idx) => {
      const ln = idx + 1;
      const trimmed = line.trimStart();
      let html;
      if (trimmed.startsWith('#')) {
        html = `<span class="yml-com">${escHtml(line)}</span>`;
      } else {
        const m = line.match(/^(\s*-?\s*)([A-Za-z0-9_.-]+)(:)(.*)$/);
        if (m) {
          const rest = m[4];
          let valHtml = escHtml(rest);
          if (/^\s*(true|false|\d+(\.\d+)?)\s*(#.*)?$/.test(rest)) {
            valHtml = `<span class="yml-num">${escHtml(rest)}</span>`;
          } else if (/^\s*["']/.test(rest)) {
            valHtml = `<span class="yml-str">${escHtml(rest)}</span>`;
          }
          html = `${escHtml(m[1])}<span class="yml-key">${escHtml(m[2])}</span>${escHtml(m[3])}${valHtml}`;
        } else if (/^\s*-\s+["']/.test(line)) {
          html = `<span class="yml-str">${escHtml(line)}</span>`;
        } else {
          html = escHtml(line);
        }
      }
      if (ln === errorLine) return `<span class="code-line-err">${html || ' '}</span>`;
      return html;
    }).join('\n') + '\n';
  }

  function highlightJsonLines(src, errorLine) {
    const lines = src.split('\n');
    return lines.map((line, idx) => {
      const ln = idx + 1;
      let html = escHtml(line)
        .replace(/(&quot;(?:\\.|[^&quot;])*&quot;)(\s*:)/g, '<span class="yml-key">$1</span>$2')
        .replace(/:(\s*)(&quot;(?:\\.|[^&quot;])*&quot;)/g, ':$1<span class="yml-str">$2</span>')
        .replace(/:(\s*)(true|false|null|-?\d+(?:\.\d+)?)/g, ':$1<span class="yml-num">$2</span>');
      if (ln === errorLine) return `<span class="code-line-err">${html || ' '}</span>`;
      return html;
    }).join('\n') + '\n';
  }

  function createLinedEditor({ textareaId, highlightId, gutterId, lang }) {
    const ta = $(textareaId);
    const pre = $(highlightId);
    const gutter = $(gutterId);
    let errorLine = null;

    const sync = () => {
      const val = ta.value;
      const lineCount = Math.max(1, val.split('\n').length);
      pre.innerHTML = lang === 'json' ? highlightJsonLines(val, errorLine) : highlightYamlLines(val, errorLine);
      let gHtml = '';
      for (let i = 1; i <= lineCount; i++) {
        gHtml += `<span class="gutter-line${i === errorLine ? ' err-line' : ''}">${i}</span>`;
      }
      gutter.innerHTML = gHtml;
      pre.scrollTop = ta.scrollTop;
      pre.scrollLeft = ta.scrollLeft;
      gutter.scrollTop = ta.scrollTop;
    };

    const setErrorLine = (ln) => {
      errorLine = ln && ln > 0 ? ln : null;
      sync();
    };

    const jumpToLine = (ln) => {
      if (!ln || ln < 1) return;
      const lines = ta.value.split('\n');
      const clamped = Math.min(ln, lines.length);
      let pos = 0;
      for (let i = 0; i < clamped - 1; i++) pos += lines[i].length + 1;
      ta.focus();
      ta.setSelectionRange(pos, pos + (lines[clamped - 1] || '').length);
      const lineHeight = parseFloat(getComputedStyle(ta).lineHeight) || 18.75;
      ta.scrollTop = Math.max(0, (clamped - 4) * lineHeight);
      pre.scrollTop = ta.scrollTop;
      gutter.scrollTop = ta.scrollTop;
    };

    ta.addEventListener('input', () => { errorLine = null; sync(); });
    ta.addEventListener('scroll', () => {
      pre.scrollTop = ta.scrollTop;
      pre.scrollLeft = ta.scrollLeft;
      gutter.scrollTop = ta.scrollTop;
    });

    return { sync, setErrorLine, jumpToLine, ta };
  }

  function extractLineNumber(msg) {
    const m = String(msg || '').match(/line\s+(\d+)/i);
    return m ? parseInt(m[1], 10) : null;
  }

  /* ---------- Reusable Lined Read-Only Code Viewer & Formatter ---------- */
  function detectCodeLanguage(raw, contentType) {
    const ct = (contentType || '').toLowerCase();
    if (ct.includes('json') || (ct.includes('javascript') && (raw.startsWith('{') || raw.startsWith('[')))) return 'json';
    if (ct.includes('xml') || ct.includes('svg')) return 'xml';
    if (ct.includes('html')) return 'html';
    if (ct.includes('yaml') || ct.includes('yml')) return 'yaml';
    if (ct.includes('x-www-form-urlencoded')) return 'form';
    const trimmed = (raw || '').trim();
    if ((trimmed.startsWith('{') && (trimmed.endsWith('}') || trimmed.includes(':'))) ||
        (trimmed.startsWith('[') && (trimmed.endsWith(']') || trimmed.includes(',')))) {
      return 'json';
    }
    if (trimmed.startsWith('<?xml') || trimmed.startsWith('<!DOCTYPE') || trimmed.startsWith('<html') || /^<[a-zA-Z][^>]*>/.test(trimmed)) {
      return 'xml';
    }
    if (/^[a-zA-Z0-9_.-]+=[^&]*(&[a-zA-Z0-9_.-]+=[^&]*)+$/.test(trimmed)) {
      return 'form';
    }
    if (/^[a-zA-Z0-9_-]+:\s+/m.test(trimmed) && trimmed.includes('\n')) {
      return 'yaml';
    }
    return 'text';
  }

  function formatJsonFallback(src) {
    const out = [];
    let indent = 0;
    let inString = false;
    let escape = false;
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      if (inString) {
        out.push(ch);
        if (escape) {
          escape = false;
        } else if (ch === '\\') {
          escape = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }
      if (ch === '"') {
        inString = true;
        out.push(ch);
      } else if (ch === '{' || ch === '[') {
        indent++;
        out.push(ch + '\n' + '  '.repeat(indent));
      } else if (ch === '}' || ch === ']') {
        indent = Math.max(0, indent - 1);
        out.push('\n' + '  '.repeat(indent) + ch);
      } else if (ch === ',') {
        out.push(',\n' + '  '.repeat(indent));
      } else if (ch === ':') {
        out.push(': ');
      } else if (!/\s/.test(ch)) {
        out.push(ch);
      }
    }
    return out.join('');
  }

  function formatXmlFallback(src) {
    if (src.includes('\n')) return src;
    return src.replace(/>\s*</g, '>\n<');
  }

  function formatCodePayload(raw, lang) {
    if (!raw) return { formatted: '', lang };
    let formatted = raw;
    if (lang === 'json') {
      try {
        const parsed = JSON.parse(raw);
        formatted = JSON.stringify(parsed, null, 2);
      } catch {
        formatted = formatJsonFallback(raw);
      }
    } else if (lang === 'form') {
      try {
        const pairs = raw.split('&').map((p) => {
          const idx = p.indexOf('=');
          if (idx === -1) return decodeURIComponent(p);
          const k = decodeURIComponent(p.slice(0, idx));
          const v = decodeURIComponent(p.slice(idx + 1));
          return `${k} = ${v}`;
        });
        formatted = pairs.join('\n');
      } catch {
        formatted = raw;
      }
    } else if (lang === 'xml' || lang === 'html') {
      formatted = formatXmlFallback(raw);
    }
    return { formatted, lang };
  }

  function highlightTextInsideHtml(html, query) {
    if (!query || !query.trim()) return html;
    let qRe;
    try {
      qRe = new RegExp(query.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    } catch {
      return html;
    }
    const parts = html.split(/(<[^>]+>)/g);
    for (let i = 0; i < parts.length; i += 2) {
      if (parts[i]) {
        parts[i] = parts[i].replace(qRe, '<mark>$&</mark>');
      }
    }
    return parts.join('');
  }

  function highlightCodeLine(line, lang, q) {
    let out = '';
    if (lang === 'json') {
      const tokenRe = /"(\\.|[^"\\])*"(?=\s*:)|"(\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\btrue\b|\bfalse\b|\bnull\b/g;
      let last = 0;
      let m;
      while ((m = tokenRe.exec(line)) !== null) {
        if (m.index > last) out += escHtml(line.slice(last, m.index));
        const tok = m[0];
        if (tok.startsWith('"')) {
          if (line.slice(m.index + tok.length).match(/^\s*:/)) {
            out += `<span class="yml-key">${escHtml(tok)}</span>`;
          } else {
            out += `<span class="yml-str">${escHtml(tok)}</span>`;
          }
        } else {
          out += `<span class="yml-num">${escHtml(tok)}</span>`;
        }
        last = m.index + tok.length;
      }
      if (last < line.length) out += escHtml(line.slice(last));
    } else if (lang === 'xml' || lang === 'html') {
      const tokenRe = /<!--[\s\S]*?-->|<\/?[a-zA-Z0-9_:-]+|[a-zA-Z0-9_:-]+(?=\s*=)|"(\\.|[^"\\])*"|'(\\.|[^'\\])*'/g;
      let last = 0;
      let m;
      while ((m = tokenRe.exec(line)) !== null) {
        if (m.index > last) out += escHtml(line.slice(last, m.index));
        const tok = m[0];
        if (tok.startsWith('<!--')) {
          out += `<span class="yml-com">${escHtml(tok)}</span>`;
        } else if (tok.startsWith('<')) {
          out += `<span class="yml-key">${escHtml(tok)}</span>`;
        } else if (tok.startsWith('"') || tok.startsWith("'")) {
          out += `<span class="yml-str">${escHtml(tok)}</span>`;
        } else {
          out += `<span class="yml-num">${escHtml(tok)}</span>`;
        }
        last = m.index + tok.length;
      }
      if (last < line.length) out += escHtml(line.slice(last));
    } else if (lang === 'yaml') {
      const m = line.match(/^(\s*-?\s*)([A-Za-z0-9_.-]+)(:)(.*)$/);
      if (m) {
        const rest = m[4];
        let valHtml = escHtml(rest);
        if (/^\s*(true|false|\d+(\.\d+)?)\s*(#.*)?$/.test(rest)) {
          valHtml = `<span class="yml-num">${escHtml(rest)}</span>`;
        } else if (/^\s*["']/.test(rest)) {
          valHtml = `<span class="yml-str">${escHtml(rest)}</span>`;
        }
        out = `${escHtml(m[1])}<span class="yml-key">${escHtml(m[2])}</span>${escHtml(m[3])}${valHtml}`;
      } else if (/^\s*-\s+["']/.test(line)) {
        out = `<span class="yml-str">${escHtml(line)}</span>`;
      } else {
        out = escHtml(line);
      }
    } else if (lang === 'form') {
      const m = line.match(/^([^=\s]+)(\s*=\s*)(.*)$/);
      if (m) {
        out = `<span class="yml-key">${escHtml(m[1])}</span>${escHtml(m[2])}<span class="yml-str">${escHtml(m[3])}</span>`;
      } else {
        out = escHtml(line);
      }
    } else {
      out = escHtml(line);
    }
    if (q) {
      out = highlightTextInsideHtml(out, q);
    }
    return out;
  }

  function renderLinedCodeBlock(raw, q, opts) {
    if (!raw) return el('p', 'muted mt-12', 'Empty body.');

    const title = typeof opts === 'string' ? opts : (opts?.title || 'Payload');
    const headers = Array.isArray(opts?.headers) ? opts.headers : [];
    const flowId = opts?.flowId || null;
    const part = opts?.part || null;
    const rawText = String(raw);
    const totalBytes = opts?.totalBytes || rawText.length;

    let explicitCt = opts?.contentType || '';
    if (!explicitCt && headers.length) {
      const found = headers.find(([k]) => k.toLowerCase() === 'content-type');
      if (found) explicitCt = found[1];
    }

    const detectedLang = detectCodeLanguage(rawText, explicitCt);
    let isWrapped = true;
    let isFormatted = true;
    let isExpanded = false;

    const formattedObj = formatCodePayload(rawText, detectedLang);
    const formattedText = formattedObj.formatted;
    const hasFormatDiff = formattedText !== rawText;

    const box = el('div', 'code-viewer-box');
    const hd = el('div', 'code-viewer-head');
    const titleWrap = el('div', 'code-viewer-title-wrap');
    titleWrap.appendChild(el('span', 'code-viewer-title', title));
    titleWrap.appendChild(el('span', 'badge badge-primary', detectedLang.toUpperCase()));

    const metaSpan = el('span', 'code-viewer-meta');
    const updateMeta = (curText) => {
      const lineCount = (curText.match(/\n/g) || []).length + 1;
      let sizeStr = fmtBytes(rawText.length);
      if (totalBytes > rawText.length) {
        sizeStr = `${fmtBytes(rawText.length)} (preview of ${fmtBytes(totalBytes)})`;
      }
      metaSpan.textContent = `${lineCount.toLocaleString()} lines · ${sizeStr}`;
    };
    updateMeta(formattedText);
    titleWrap.appendChild(metaSpan);
    hd.appendChild(titleWrap);

    const actions = el('div', 'code-viewer-actions');
    const wrapBtn = el('button', 'btn btn-xs btn-primary', 'Wrap: ON');
    const fmtBtn = hasFormatDiff ? el('button', 'btn btn-xs btn-primary', 'Format: ON') : null;
    const expBtn = el('button', 'btn btn-xs btn-ghost', 'Expand');
    const cpBtn = el('button', 'btn btn-xs btn-ghost', 'Copy');
    cpBtn.onclick = () => {
      const curText = isFormatted ? formattedText : rawText;
      copyText(curText, 'Content copied');
    };

    actions.appendChild(wrapBtn);
    if (fmtBtn) actions.appendChild(fmtBtn);
    actions.appendChild(expBtn);
    actions.appendChild(cpBtn);

    if (flowId && part) {
      const dlBtn = el('button', 'btn btn-xs btn-ghost', 'Download');
      dlBtn.onclick = () => downloadFlowBody(flowId, part);
      actions.appendChild(dlBtn);
    }
    hd.appendChild(actions);
    box.appendChild(hd);

    const sc = el('div', 'code-viewer-scroll');
    const tbl = el('table', 'code-viewer-table');
    const tb = el('tbody');
    tbl.appendChild(tb);
    sc.appendChild(tbl);
    box.appendChild(sc);

    const renderLines = () => {
      tb.textContent = '';
      const activeText = isFormatted ? formattedText : rawText;
      updateMeta(activeText);
      const lines = activeText.split('\n');
      const langForHighlight = isFormatted ? detectedLang : 'text';
      const frag = document.createDocumentFragment();
      lines.forEach((line, idx) => {
        const tr = document.createElement('tr');
        const tdLn = document.createElement('td');
        tdLn.className = 'cv-ln';
        tdLn.textContent = String(idx + 1);

        const tdCode = document.createElement('td');
        tdCode.className = 'cv-code';
        tdCode.innerHTML = highlightCodeLine(line, langForHighlight, q);

        tr.append(tdLn, tdCode);
        frag.appendChild(tr);
      });
      tb.appendChild(frag);
    };

    wrapBtn.onclick = () => {
      isWrapped = !isWrapped;
      wrapBtn.textContent = isWrapped ? 'Wrap: ON' : 'Wrap: OFF';
      wrapBtn.classList.toggle('btn-primary', isWrapped);
      wrapBtn.classList.toggle('btn-ghost', !isWrapped);
      tbl.classList.toggle('no-wrap', !isWrapped);
    };

    if (fmtBtn) {
      fmtBtn.onclick = () => {
        isFormatted = !isFormatted;
        fmtBtn.textContent = isFormatted ? 'Format: ON' : 'Raw';
        fmtBtn.classList.toggle('btn-primary', isFormatted);
        fmtBtn.classList.toggle('btn-ghost', !isFormatted);
        renderLines();
      };
    }

    expBtn.onclick = () => {
      isExpanded = !isExpanded;
      expBtn.textContent = isExpanded ? 'Collapse' : 'Expand';
      expBtn.classList.toggle('btn-primary', isExpanded);
      expBtn.classList.toggle('btn-ghost', !isExpanded);
      sc.classList.toggle('expanded', isExpanded);
    };

    renderLines();
    return box;
  }

  /* ---------- Reusable Colored Diff Viewer with Line Numbers & File Path ---------- */
  function renderDiffViewer({ filePath, diffText }) {
    const wrap = el('div', 'diff-viewer');
    const lines = (diffText || '').split('\n');
    let added = 0;
    let removed = 0;
    lines.forEach((l) => {
      if (l.startsWith('+') && !l.startsWith('+++')) added++;
      else if (l.startsWith('-') && !l.startsWith('---')) removed++;
    });

    const head = el('div', 'diff-header');
    const pathEl = el('code', 'file-path-val', filePath || 'egress.yaml');
    const right = el('div', 'btn-row');
    const stats = el('span', 'diff-stats');
    stats.append(el('span', 'diff-stat-add', `+${added}`), el('span', 'diff-stat-del', `-${removed}`));
    const copyBtn = el('button', 'btn btn-xs btn-ghost', 'Copy Path');
    copyBtn.onclick = () => copyText(filePath || 'egress.yaml', 'File path copied');
    right.append(stats, copyBtn);
    head.append(pathEl, right);
    wrap.appendChild(head);

    const scroll = el('div', 'diff-scroll');
    const tbl = el('table', 'diff-table');
    const tb = el('tbody');
    let oldLn = 0;
    let newLn = 0;

    if (!diffText || !diffText.trim()) {
      const tr = el('tr');
      const td = el('td', 'muted', '(no changes)');
      td.colSpan = 4;
      tr.appendChild(td);
      tb.appendChild(tr);
    } else {
      lines.forEach((line) => {
        if (line.startsWith('---') || line.startsWith('+++')) {
          const tr = el('tr', 'diff-row-hunk');
          tr.append(el('td', 'diff-ln', ''), el('td', 'diff-ln', ''), el('td', 'diff-sign', ''), el('td', 'diff-code', line));
          tb.appendChild(tr);
          return;
        }
        const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
        if (hunk) {
          oldLn = parseInt(hunk[1], 10);
          newLn = parseInt(hunk[2], 10);
          const tr = el('tr', 'diff-row-hunk');
          tr.append(el('td', 'diff-ln', '...'), el('td', 'diff-ln', '...'), el('td', 'diff-sign', '@@'), el('td', 'diff-code', line));
          tb.appendChild(tr);
          return;
        }
        if (line.startsWith('+')) {
          const tr = el('tr', 'diff-row-add');
          tr.append(el('td', 'diff-ln', ''), el('td', 'diff-ln', newLn || ''), el('td', 'diff-sign', '+'), el('td', 'diff-code', line.slice(1)));
          if (newLn) newLn++;
          tb.appendChild(tr);
        } else if (line.startsWith('-')) {
          const tr = el('tr', 'diff-row-del');
          tr.append(el('td', 'diff-ln', oldLn || ''), el('td', 'diff-ln', ''), el('td', 'diff-sign', '-'), el('td', 'diff-code', line.slice(1)));
          if (oldLn) oldLn++;
          tb.appendChild(tr);
        } else {
          const tr = el('tr', 'diff-row-ctx');
          tr.append(el('td', 'diff-ln', oldLn || ''), el('td', 'diff-ln', newLn || ''), el('td', 'diff-sign', ' '), el('td', 'diff-code', line.startsWith(' ') ? line.slice(1) : line));
          if (oldLn) oldLn++;
          if (newLn) newLn++;
          tb.appendChild(tr);
        }
      });
    }
    tbl.appendChild(tb);
    scroll.appendChild(tbl);
    wrap.appendChild(scroll);
    return wrap;
  }

  /* ---------- Sort Indicator Helper ---------- */
  function updateSortHeaders(tableId, sortObj) {
    document.querySelectorAll(`#${tableId} th[data-sort]`).forEach((th) => {
      const ind = th.querySelector('.sort-ind');
      const active = th.dataset.sort === sortObj.key;
      th.classList.toggle('sort-active', active);
      if (ind) ind.textContent = active ? (sortObj.dir > 0 ? '▲' : '▼') : '⇅';
    });
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    if (opts.body && typeof opts.body !== 'string' && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    if (res.status === 401) {
      showAuthOverlay('Session token required or expired.');
      throw new Error('Unauthorized');
    }
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((data && (data.error || data.message)) || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function applyTheme(theme) {
    let t = theme;
    if (t === 'system') {
      t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
    }
    if (t !== 'light' && t !== 'dark') t = 'dark';
    state.theme = t;
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem(THEME_KEY, t);
    const btn = $('theme-btn');
    if (btn) {
      btn.innerHTML = t === 'dark' ? SUN_SVG : MOON_SVG;
      btn.title = t === 'dark' ? 'Switch to warm light theme' : 'Switch to calm dark theme';
      btn.setAttribute('aria-label', btn.title);
    }
  }

  function applyScale(scale) {
    const sc = ['s', 'm', 'l', 'xl'].includes(scale) ? scale : 'm';
    state.scale = sc;
    document.documentElement.setAttribute('data-scale', sc);
    localStorage.setItem(SCALE_KEY, sc);
    document.querySelectorAll('.scale-btn[data-scale]').forEach((b) => {
      b.classList.toggle('active', b.dataset.scale === sc);
    });
  }

  function applySidebarCollapsed(collapsed) {
    state.sidebarCollapsed = Boolean(collapsed);
    const shell = $('app-shell');
    if (shell) shell.classList.toggle('sb-collapsed', state.sidebarCollapsed);
    localStorage.setItem(SB_COLLAPSED_KEY, state.sidebarCollapsed ? '1' : '0');
    const btn = $('sidebar-collapse-btn');
    if (btn) {
      btn.setAttribute('aria-expanded', state.sidebarCollapsed ? 'false' : 'true');
      btn.dataset.tipTitle = state.sidebarCollapsed
        ? 'Expand Sidebar (Shortcut: [)'
        : 'Collapse Sidebar to Icon Rail (Shortcut: [)';
    }
  }

  function setMobileSidebar(open) {
    state.mobileNavOpen = Boolean(open);
    const sb = $('sidebar');
    const bd = $('sidebar-backdrop');
    if (sb) sb.classList.toggle('open', state.mobileNavOpen);
    if (bd) bd.classList.toggle('hidden', !state.mobileNavOpen);
  }

  function syncKpiFilterActive() {
    const verdict = ($('flow-filter-verdict') && $('flow-filter-verdict').value) || '';
    const rewritten = Boolean($('flow-filter-rewritten') && $('flow-filter-rewritten').checked);
    document.querySelectorAll('[data-kpi-filter]').forEach((card) => {
      const f = card.dataset.kpiFilter;
      const isActive = (f === 'REWRITTEN' && rewritten)
        || (f === 'BLOCKED' && verdict === 'BLOCKED')
        || (f === 'DLP_ALERT' && verdict === 'DLP_ALERT')
        || (f === 'all' && !verdict && !rewritten);
      card.classList.toggle('kpi-active', isActive);
    });
  }

  function openSecurityPostureModal() {
    const st = state.lastControlStatus;
    const meta = state.meta;
    const cli = state.brand.cli_alias || 'gtap';
    const ca = st && st.ca_trust;
    const caLabel = ca
      ? `OS: ${ca.system_ca_installed ? 'Trusted' : 'Not installed'} · Browsers: ${(ca.trusted_nss_stores || []).length}/${(ca.trusted_nss_stores || []).length + (ca.untrusted_nss_stores || []).length}`
      : 'Checking...';
    const modeLabels = {
      direct: 'Direct (Firewall Off)',
      proxy: 'Explicit Proxy',
      transparent: 'Transparent Host',
      'transparent-containers': 'Transparent + Containers',
    };
    const listeners = st && st.proxy && st.proxy.active_listeners && st.proxy.active_listeners.length
      ? st.proxy.active_listeners.join(' · ')
      : (st && st.proxy ? st.proxy.http_proxy : '127.0.0.1:8080');

    $('modal-title').textContent = 'Local Security & Session Posture';
    const mb = $('modal-body');
    mb.textContent = '';

    const kv = el('div', 'kv-list');
    const rows = [
      ['Bind Interface', '127.0.0.1 (Loopback Only)'],
      ['API Authentication', '256-bit Bearer Token (constant-time)'],
      ['Same-Origin Guard', 'Loopback Origin enforcement on mutations'],
      ['Offline CSP', "default-src 'self' (0 external hosts)"],
      ['Active Routing Mode', modeLabels[state.activeMode] || state.activeMode],
      ['Proxy Listeners', listeners],
      ['Root CA Trust', caLabel],
      ['UI Secret Masking', state.maskSecrets ? 'ON (redacting tokens in inspector)' : 'OFF'],
      ['Logging Mode', ($('select-logging-mode') && $('select-logging-mode').value) || 'flagged'],
      ['Wireshark sharkd', meta && meta.sharkd_available ? 'Available (Tier-2 deep dissect)' : 'Not installed'],
    ];
    rows.forEach(([k, v]) => {
      const row = el('div', 'kv-row');
      row.appendChild(el('span', 'kv-k', k));
      row.appendChild(el('span', 'kv-v', v));
      kv.appendChild(row);
    });
    mb.appendChild(kv);

    const cmdWrap = el('div', 'cmd-box mt-12');
    const cmdCode = el('code', '', `${cli} token show`);
    const copyBtn = el('button', 'btn btn-sm', 'Copy Token Cmd');
    copyBtn.type = 'button';
    copyBtn.onclick = () => copyText(`${cli} token show`, 'CLI command copied');
    cmdWrap.append(cmdCode, copyBtn);
    mb.appendChild(cmdWrap);

    const mf = $('modal-foot');
    mf.textContent = '';
    const goCtrl = el('button', 'btn btn-sm', 'Open Control Center');
    goCtrl.type = 'button';
    goCtrl.onclick = () => { closeModal(); switchTab('control'); };
    const doneBtn = el('button', 'btn btn-sm btn-primary', 'Done');
    doneBtn.type = 'button';
    doneBtn.onclick = closeModal;
    mf.append(goCtrl, doneBtn);
    $('modal-backdrop').classList.remove('hidden');
  }

  function showAuthOverlay(errMsg) {
    $('auth-overlay').classList.remove('hidden');
    const eb = $('auth-error');
    if (errMsg) { eb.textContent = errMsg; eb.classList.remove('hidden'); }
    else { eb.classList.add('hidden'); }
  }

  function hideAuthOverlay() {
    $('auth-overlay').classList.add('hidden');
  }

  async function loadBrandPublic() {
    try {
      const res = await fetch('/api/brand');
      if (res.ok) {
        const b = await res.json();
        state.brand = b;
        document.title = b.app_name;
        $('brand-name').textContent = b.app_name;
        $('brand-version').textContent = `v${b.version}`;
        $('auth-app-name').textContent = b.app_name;
        $('auth-tagline').textContent = b.tagline || 'Enter your local bearer token to unlock.';
        $('auth-cli-hint').textContent = `${b.cli_alias} token show`;
        $('cc-cmd-env').textContent = `eval "$(${b.cli_alias} env)"`;
        $('cc-cmd-run').textContent = `${b.cli_alias} run -- curl https://api.github.com/zen`;
        if ($('about-cmd-upgrade')) $('about-cmd-upgrade').textContent = `${b.cli_alias} update`;
        $('about-cmd-check').textContent = `${b.cli_alias} update --check`;
        $('about-cmd-local').textContent = `${b.cli_alias} update --from-local ./target/release/${b.slug}`;
      }
    } catch {}
  }

  const policyEditor = createLinedEditor({
    textareaId: 'policy-editor',
    highlightId: 'policy-highlight',
    gutterId: 'policy-gutter',
    lang: 'yaml',
  });
  const customRulesEditor = createLinedEditor({
    textareaId: 'custom-rules-editor',
    highlightId: 'custom-rules-highlight',
    gutterId: 'custom-rules-gutter',
    lang: 'json',
  });

  async function bootstrap() {
    initTooltips();
    initSplitters();
    applySidebarCollapsed(localStorage.getItem(SB_COLLAPSED_KEY) === '1');
    applyScale(localStorage.getItem(SCALE_KEY) || 'm');
    applyTheme(localStorage.getItem(THEME_KEY) || 'dark');
    syncKpiFilterActive();
    await loadBrandPublic();

    const urlParams = new URLSearchParams(window.location.search);
    const qTok = urlParams.get('token');
    if (qTok) {
      state.token = qTok.trim();
      localStorage.setItem(TOKEN_KEY, state.token);
      urlParams.delete('token');
      const clean = window.location.pathname + (urlParams.toString() ? `?${urlParams}` : '') + (window.location.hash || '');
      history.replaceState(null, '', clean);
    } else {
      state.token = localStorage.getItem(TOKEN_KEY) || '';
    }

    if (!state.token) {
      showAuthOverlay('');
      return;
    }
    await initAuthenticated();
  }

  async function initAuthenticated() {
    try {
      const meta = await api('/api/meta');
      state.meta = meta;
      hideAuthOverlay();
      state.maskSecrets = !!meta.mask_secrets;
      updateMaskButton();
      $('select-logging-mode').value = meta.logging_mode || 'flagged';
      if (meta.paths) {
        if ($('control-config-file-path')) $('control-config-file-path').textContent = meta.paths.config_file || 'config.yaml';
        if ($('cc-cmd-docker-ca') && meta.paths.ca_cert) {
          const slug = state.brand?.slug || 'glasstap';
          $('cc-cmd-docker-ca').textContent = `docker cp ${meta.paths.ca_cert} <container>:/usr/local/share/ca-certificates/${slug}-ca.crt && docker exec -u 0 <container> update-ca-certificates`;
        }
        $('policy-file-path').textContent = meta.paths.policy_file || 'egress.yaml';
        $('rewrites-file-path').textContent = meta.paths.rewrites_file || 'rewrites.yaml';
        $('custom-rules-file-path').textContent = meta.paths.custom_rules_file || 'dissector_rules.json';
        $('pcap-rec-dir-hint').textContent = meta.paths.recordings_dir ? `Folder: ${meta.paths.recordings_dir}` : '';
      }
      renderAbout(meta);
      await Promise.all([
        refreshFlows(),
        refreshAiDecisions(),
        refreshSemanticRules(),
        refreshFingerprints(),
        refreshRewriteTemplates(),
        loadAiToolsManifest(),
        refreshControlStatus(),
        refreshAiConfig(),
        refreshStats(),
      ]);
      renderAiDrawerContext();
      connectWs();
      applyUrlHashState();
      // Quiet cosmetic update check in background
      checkUpdateSilent();
    } catch (e) {
      showAuthOverlay(e.message || 'Authentication failed');
    }
  }

  function updateMaskButton() {
    const label = state.maskSecrets ? 'Mask: ON' : 'Mask: OFF';
    ['btn-mask-toggle', 'btn-mobile-mask'].forEach((id) => {
      const btn = $(id);
      if (!btn) return;
      btn.textContent = label;
      btn.classList.toggle('btn-warn', state.maskSecrets);
    });
  }

  function connectWs() {
    if (state.ws) {
      const prev = state.ws;
      state.ws = null;
      try { prev.close(); } catch {}
    }
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/ws/flows?token=${encodeURIComponent(state.token)}`);
    state.ws = ws;
    ws.onopen = () => {
      if (state.ws !== ws) return;
      $('ws-dot').className = 'status-dot ok';
      $('ws-label').textContent = 'Live';
    };
    ws.onclose = () => {
      if (state.ws !== ws) return;
      $('ws-dot').className = 'status-dot warn';
      $('ws-label').textContent = 'Reconnecting';
      setTimeout(() => { if (state.token && state.ws === ws) connectWs(); }, 2500);
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg && msg.type === 'ai_decision' && msg.item) {
          upsertAiDecisionLocal(msg.item);
          return;
        }
        if (msg && msg.type === 'ui_action' && msg.action) {
          applyAiUiActions([msg.action]);
          return;
        }
        if (state.paused) return;
        const flow = (msg && msg.type === 'flow' && msg.flow) ? msg.flow : msg;
        if (!flow || !flow.id || !flow.timestamp) return;
        if (flow.total_bytes === undefined) {
          flow.total_bytes = (flow.req_bytes || 0) + (flow.resp_bytes || 0);
        }
        if (flow.process) {
          const sel = $('flow-filter-process');
          if (sel && !Array.from(sel.options).some((o) => o.value === flow.process)) {
            const o = el('option', '', flow.process);
            o.value = flow.process;
            sel.appendChild(o);
          }
        }
        if (msg && msg.stats) {
          applyStatsData(msg.stats);
        } else {
          scheduleStatsRefresh();
        }
        if (!flowMatchesActiveFilters(flow)) {
          return;
        }
        const existingIdx = state.flows.findIndex((x) => x.id === flow.id);
        if (existingIdx >= 0) state.flows[existingIdx] = flow;
        else state.flows.unshift(flow);
        if (state.flows.length > 600) state.flows.pop();
        scheduleFlowsRender();
      } catch {}
    };
  }

  let flowsRenderRaf = 0;
  function scheduleFlowsRender() {
    if (flowsRenderRaf) return;
    flowsRenderRaf = requestAnimationFrame(() => {
      flowsRenderRaf = 0;
      renderFlowsTable();
    });
  }

  let statsRefreshTimer = 0;
  function scheduleStatsRefresh() {
    if (statsRefreshTimer) return;
    statsRefreshTimer = setTimeout(() => {
      statsRefreshTimer = 0;
      refreshStats();
    }, 350);
  }

  function applyStatsData(s) {
    if (!s) return;
    $('kpi-total').textContent = s.total_flows;
    $('kpi-blocked').textContent = s.blocked_flows;
    $('kpi-rewritten').textContent = s.rewritten_flows;
    $('kpi-dlp').textContent = s.dlp_flows;
    if ($('sb-flows-badge')) $('sb-flows-badge').textContent = String(s.total_flows || 0);
    if ($('sb-blocked-badge')) {
      $('sb-blocked-badge').textContent = String(s.blocked_flows || 0);
      $('sb-blocked-badge').classList.toggle('hidden', !s.blocked_flows);
    }
    if ($('sb-rewritten-badge')) {
      $('sb-rewritten-badge').textContent = String(s.rewritten_flows || 0);
      $('sb-rewritten-badge').classList.toggle('hidden', !s.rewritten_flows);
    }
  }

  async function refreshStats() {
    try {
      const s = await api('/api/stats');
      applyStatsData(s);
    } catch {}
  }

  function updatePcapRecUI(rec) {
    state.pcapRecording = rec || { active: false, packet_count: 0 };
    const active = !!state.pcapRecording.active;
    $('btn-pcap-rec-start').classList.toggle('hidden', active);
    $('btn-pcap-rec-stop').classList.toggle('hidden', !active);
    $('tab-pcap-rec-dot').classList.toggle('hidden', !active);
    const badge = $('pcap-rec-badge');
    if (active) {
      badge.className = 'badge badge-danger';
      badge.textContent = `REC ● ${fmtDuration(rec.started_at)} · ${rec.packet_count || 0} pkts · ${rec.file || ''}`;
    } else if (rec && rec.file) {
      badge.className = 'badge badge-ok';
      badge.textContent = `Saved: ${rec.file} (${rec.packet_count || 0} pkts)`;
    } else {
      badge.className = 'badge';
      badge.textContent = 'Idle';
    }

    // Update Control Center state tile
    const tPcap = $('tile-pcap');
    if (tPcap) {
      tPcap.classList.toggle('tile-rec', active);
      $('tile-pcap-dot').className = active ? 'status-dot rec' : 'status-dot';
      $('tile-pcap-text').textContent = active ? `Recording (${rec.packet_count || 0} pkts)` : 'Idle';
    }

    clearInterval(state.pcapPollTimer);
    if (active) {
      state.pcapPollTimer = setInterval(async () => {
        try {
          const r = await api('/api/pcap/files');
          updatePcapRecUI(r.recording);
        } catch {}
      }, 1500);
    }
  }

  function syncDnsControls() {
    const startBtn = $('cc-dns-start');
    const stopBtn = $('cc-dns-stop');
    const credsBox = $('cc-dns-creds-box');
    const passVal = $('cc-dns-pass-value');
    const passToggle = $('cc-dns-pass-toggle');
    const cliHint = $('cc-dns-creds-cli');
    if (!startBtn || !stopBtn) return;

    if (cliHint) cliHint.textContent = `${state.brand.cli_alias || 'gtap'} dns creds`;

    if (state.dns.container_managed) {
      startBtn.disabled = true;
      stopBtn.disabled = true;
      startBtn.className = 'btn btn-sm btn-primary';
      startBtn.textContent = 'Start DNS';
      markButtonStateUpdated(startBtn);
      markButtonStateUpdated(stopBtn);
      if (credsBox) credsBox.classList.add('hidden');
      return;
    }

    const selected = ($('cc-dns-provider') && $('cc-dns-provider').value) || 'adguard';
    const running = !!state.dns.running;
    const activeProv = state.dns.provider || 'adguard';

    if (running && selected === activeProv) {
      startBtn.disabled = true;
      startBtn.className = 'btn btn-sm btn-ok-active';
      startBtn.textContent = '✓ DNS Running';
      stopBtn.disabled = false;
    } else if (running && selected !== activeProv) {
      startBtn.disabled = false;
      startBtn.className = 'btn btn-sm btn-primary';
      startBtn.textContent = 'Switch & Start';
      stopBtn.disabled = false;
    } else {
      startBtn.disabled = false;
      startBtn.className = 'btn btn-sm btn-primary';
      startBtn.textContent = 'Start DNS';
      stopBtn.disabled = true;
    }
    markButtonStateUpdated(startBtn);
    markButtonStateUpdated(stopBtn);

    if (credsBox) {
      const showCreds = running && !!state.dns.has_password;
      credsBox.classList.toggle('hidden', !showCreds);
      if (showCreds && passVal && passToggle) {
        if (state.dnsPassRevealed && state.dnsPasswordCache) {
          passVal.textContent = state.dnsPasswordCache;
          passToggle.textContent = 'Hide';
        } else {
          passVal.textContent = '••••••••••••••••••••••••';
          passToggle.textContent = 'Show';
        }
      }
    }
  }

  function renderCaTrustStatus(ca, rt) {
    const box = $('cc-ca-trust-box');
    if (!box || !ca) return;
    const osB = $('cc-ca-os-badge');
    const brB = $('cc-ca-browser-badge');
    const toolB = $('cc-ca-tool-badge');
    const det = $('cc-ca-trust-detail');
    const provWrap = $('cc-ca-provision-wrap');

    osB.textContent = ca.system_ca_installed ? 'OS Store: Trusted' : 'OS Store: Not Installed';
    osB.className = ca.system_ca_installed ? 'badge badge-ok' : 'badge badge-warn';

    const trustedN = (ca.trusted_nss_stores || []).length;
    const untrustedN = (ca.untrusted_nss_stores || []).length;
    const totalN = trustedN + untrustedN;

    if (!ca.certutil_available) {
      toolB.textContent = 'certutil: Missing';
      toolB.className = 'badge badge-warn';
      brB.textContent = 'Browsers: Cannot Probe';
      brB.className = 'badge badge-warn';
      if (provWrap && (!rt || !rt.is_container)) provWrap.classList.remove('hidden');
      const bList = (ca.detected_browsers && ca.detected_browsers.length)
        ? ca.detected_browsers.join(', ')
        : 'Chrome/Brave/Chromium/Firefox';
      det.textContent = `Missing 'certutil' — cannot populate browser CA trust stores (${bList}). Check "Auto-install missing certutil" above or run: ${ca.certutil_install_cmd}`;
    } else {
      toolB.textContent = 'certutil: Ready';
      toolB.className = 'badge badge-ok';
      if (provWrap) provWrap.classList.add('hidden');
      if (totalN === 0) {
        brB.textContent = 'Browsers: None Found';
        brB.className = 'badge';
      } else if (untrustedN === 0) {
        brB.textContent = `Browsers: Trusted (${trustedN}/${totalN})`;
        brB.className = 'badge badge-ok';
      } else {
        brB.textContent = `Browsers: ${trustedN}/${totalN} Trusted`;
        brB.className = 'badge badge-warn';
      }
      const parts = [];
      if (trustedN > 0) parts.push(`Trusted: ${ca.trusted_nss_stores.join(', ')}`);
      if (untrustedN > 0) parts.push(`Untrusted: ${ca.untrusted_nss_stores.join(', ')}`);
      det.textContent = parts.join(' · ') || 'No browser NSS stores discovered yet.';
    }
  }

  async function refreshControlStatus() {
    try {
      const st = await api('/api/control/status');
      state.lastControlStatus = st;
      if (st.config_file && $('control-config-file-path')) {
        $('control-config-file-path').textContent = st.config_file;
      }
      state.proxyRunning = !!st.proxy.running;
      state.activeMode = st.active_mode || (st.firewall.active ? (st.firewall.containers_enabled ? 'transparent-containers' : 'transparent') : (state.proxyRunning ? 'proxy' : 'direct'));

      $('proxy-dot').className = state.proxyRunning ? 'status-dot ok' : 'status-dot err';
      $('proxy-btn-label').textContent = state.proxyRunning ? 'Proxy: Running' : 'Proxy: Stopped';
      if ($('sb-proxy-dot')) {
        $('sb-proxy-dot').className = state.proxyRunning ? 'dot dot-good' : 'dot dot-crit';
      }
      if ($('sb-port-pill')) {
        const portNum = st.http_proxy_port || (st.proxy && st.proxy.http_proxy && st.proxy.http_proxy.split(':').pop()) || '8080';
        $('sb-port-pill').textContent = `:${portNum}`;
      }
      if ($('sec-chip-label')) {
        const caOk = st.ca_trust && st.ca_trust.system_ca_installed;
        $('sec-chip-label').textContent = caOk ? 'Bearer · CA Trusted' : 'Bearer · CA Untrusted';
      }

      const modeLabels = {
        direct: 'Direct (Firewall Off)',
        proxy: 'Explicit Proxy',
        transparent: 'Transparent Host',
        'transparent-containers': 'Transparent + Containers',
      };
      const modeText = modeLabels[state.activeMode] || 'Direct';
      const topPill = $('topbar-mode-pill');
      if (topPill) {
        topPill.textContent = modeText;
        topPill.title = `Mode: ${modeText}`;
      }

      // At-a-glance Control Center State Strip
      const tProxy = $('tile-proxy');
      tProxy.classList.toggle('tile-active', state.proxyRunning);
      $('tile-proxy-dot').className = state.proxyRunning ? 'status-dot ok' : 'status-dot err';
      $('tile-proxy-text').textContent = state.proxyRunning ? `Running (${st.proxy.http_proxy.replace(/^https?:\/\//, '')})` : 'Stopped';

      const tRoute = $('tile-routing');
      tRoute.classList.toggle('tile-active', state.activeMode !== 'direct');
      $('tile-routing-dot').className = state.activeMode !== 'direct' ? 'status-dot ok' : 'status-dot';
      $('tile-routing-text').textContent = modeText;

      const dns = st.dns;
      const tDns = $('tile-dns');
      tDns.classList.toggle('tile-active', !!(dns && dns.running));
      $('tile-dns-dot').className = (dns && dns.running) ? 'status-dot ok' : 'status-dot';
      $('tile-dns-text').textContent = (dns && dns.running) ? `${dns.provider} (${dns.dns_endpoint})` : 'Stopped';

      if (st.pcap_recording) updatePcapRecUI(st.pcap_recording);

      // Proxy Engine Card
      $('cc-proxy-badge').textContent = state.proxyRunning ? 'Running' : 'Stopped';
      $('cc-proxy-badge').className = state.proxyRunning ? 'badge badge-ok' : 'badge badge-danger';
      const proxyStartBtn = $('cc-proxy-start');
      const proxyStopBtn = $('cc-proxy-stop');
      proxyStartBtn.classList.toggle('btn-ok-active', state.proxyRunning);
      proxyStartBtn.textContent = state.proxyRunning ? '✓ Proxy Running' : 'Start Proxy';
      proxyStartBtn.disabled = state.proxyRunning;
      proxyStopBtn.disabled = !state.proxyRunning;
      markButtonStateUpdated(proxyStartBtn);
      markButtonStateUpdated(proxyStopBtn);

      let listeners = (st.proxy.active_listeners && st.proxy.active_listeners.length)
        ? st.proxy.active_listeners.join('  ·  ')
        : `Configured: ${st.proxy.http_proxy} · ${st.proxy.socks5_proxy} · ${st.proxy.transparent_proxy}`;
      const reassignments = (st.instance && st.instance.port_reassignments && st.instance.port_reassignments.length)
        ? st.instance.port_reassignments
        : (st.proxy.port_reassignments || []);
      if (reassignments.length) {
        const raTxt = reassignments.map((r) => `${r.service} ${r.requested}->${r.assigned}`).join(', ');
        listeners += `  (auto-port: ${raTxt})`;
      }
      $('cc-proxy-listeners').textContent = listeners;

      // Runtime & Routing Mode Card
      const rt = st.runtime;
      renderCaTrustStatus(st.ca_trust, rt);
      if (rt) {
        $('cc-runtime-badge').textContent = rt.mode_label || 'Host';
        $('cc-runtime-badge').className = rt.can_elevate_from_ui ? 'badge badge-ok mt-4' : 'badge badge-warn mt-4';
        $('cc-runtime-summary').textContent = rt.summary || '';
        const inContainer = !!rt.is_container;
        ['cc-dns-start', 'cc-dns-stop', 'cc-dns-revert', 'cc-dns-provider', 'cc-dns-route'].forEach((id) => {
          const node = $(id);
          if (node) node.disabled = inContainer;
        });
        const portalBtn = document.querySelector('[data-route-mode="portal"]');
        if (portalBtn) portalBtn.disabled = inContainer;
        const tcBtn = document.querySelector('[data-route-mode="transparent-containers"]');
        if (tcBtn) tcBtn.disabled = inContainer;
      }

      const fw = st.firewall;
      $('cc-fw-badge').textContent = modeText;
      $('cc-fw-badge').className = fw.active ? 'badge badge-ok' : (state.proxyRunning ? 'badge badge-primary' : 'badge');
      $('cc-fw-detail').textContent = `${fw.backend} (table: ${fw.table_name}) — ${fw.detail}`;

      // Highlight active routing mode button unmistakably
      document.querySelectorAll('.mode-btn[data-route-mode]').forEach((btn) => {
        const isActive = btn.dataset.routeMode === state.activeMode;
        btn.classList.toggle('btn-mode-active', isActive);
        const baseLabel = btn.dataset.baseLabel || btn.textContent.replace(/^✓\s*/, '');
        btn.dataset.baseLabel = baseLabel;
        btn.textContent = isActive ? `✓ ${baseLabel}` : baseLabel;
        markButtonStateUpdated(btn);
      });

      // DNS Card
      if (rt && rt.is_container) {
        state.dns = { running: false, provider: 'adguard', has_password: false, ui_url: '', container_managed: true };
        state.dnsPassRevealed = false;
        state.dnsPasswordCache = null;
        $('cc-dns-badge').textContent = 'Container Managed';
        $('cc-dns-badge').className = 'badge';
        $('cc-dns-detail').textContent = 'Container mode detected: host systemd-resolved and rootless DNS sidecar controls are disabled.';
        $('cc-dns-ui-link').classList.add('hidden');
        syncDnsControls();
      } else if (dns) {
        state.dns = {
          running: !!dns.running,
          provider: dns.provider || 'adguard',
          has_password: !!dns.has_password,
          ui_url: dns.ui_url || '',
          container_managed: false,
        };
        if (!state.dns.running || !state.dns.has_password) {
          state.dnsPassRevealed = false;
          state.dnsPasswordCache = null;
        }
        $('cc-dns-badge').textContent = dns.running ? `${dns.provider} Running` : 'Stopped';
        $('cc-dns-badge').className = dns.running ? 'badge badge-ok' : 'badge';
        $('cc-dns-detail').textContent = `${dns.detail} (Endpoint: ${dns.dns_endpoint}, Host routed: ${dns.host_dns.sinkhole_routed ? 'yes' : 'no'})`;
        $('cc-dns-provider').value = dns.provider || 'adguard';
        const uiLink = $('cc-dns-ui-link');
        uiLink.href = dns.ui_url;
        uiLink.classList.toggle('hidden', !dns.running);
        syncDnsControls();
      }

      $('select-logging-mode').value = st.logging_mode || 'flagged';
      $('cc-logging-mode').value = st.logging_mode || 'flagged';
      $('cc-ring-size').value = st.ring_capacity || 500;
      $('cc-ignore-hosts').value = (st.ignore_hosts || []).join('\n');
      if ($('cc-http-port') && document.activeElement !== $('cc-http-port')) {
        $('cc-http-port').value = st.http_proxy_port ?? 8080;
      }
      if ($('cc-socks-port') && document.activeElement !== $('cc-socks-port')) {
        $('cc-socks-port').value = st.socks5_port ?? 1080;
      }
      if ($('cc-transparent-port') && document.activeElement !== $('cc-transparent-port')) {
        $('cc-transparent-port').value = st.transparent_port ?? 8443;
      }
      if ($('cc-transparent-ports') && document.activeElement !== $('cc-transparent-ports')) {
        $('cc-transparent-ports').value = (st.transparent_ports || [80, 443]).join(', ');
      }
      if ($('cc-transparent-all-ports')) {
        const allP = Boolean(st.transparent_all_ports);
        $('cc-transparent-all-ports').checked = allP;
        if ($('cc-transparent-ports')) $('cc-transparent-ports').disabled = allP;
      }
      if ($('cc-auto-passthrough')) {
        $('cc-auto-passthrough').checked = st.auto_passthrough_on_tls_error !== false;
      }
      if ($('cc-tls-fail-threshold') && Number.isInteger(st.tls_fail_threshold)) {
        $('cc-tls-fail-threshold').value = String(st.tls_fail_threshold);
      }
      const spHosts = st.session_passthrough_hosts || (st.proxy && st.proxy.session_passthrough_hosts) || [];
      if ($('cc-session-bypass-row')) {
        $('cc-session-bypass-row').classList.toggle('hidden', spHosts.length === 0);
        $('cc-session-bypass-list').textContent = spHosts.join(', ');
      }

      if (st.cache) {
        $('cc-cache-summary').textContent = `${st.cache.cache_dir} — ${st.cache.total_files} files (${fmtBytes(st.cache.total_bytes)}) across captures, logs, archived flows, and scratch.`;
      }

      // Manifest list with plain-English tooltips (and calm non-alarming badges for root alterations)
      const mBox = $('cc-manifest-list');
      mBox.textContent = '';
      const rp = st.manifest && st.manifest.runtime_ports;
      if (rp) {
        const raNote = (rp.reassignments && rp.reassignments.length)
          ? ` — auto-reassigned: ${rp.reassignments.map((r) => `${r.service} ${r.requested}->${r.assigned}`).join(', ')}`
          : '';
        mBox.appendChild(el('div', 'muted mb-8', `Active Runtime Ports (PID ${rp.pid}): UI :${rp.ui_port} · HTTP :${rp.http_proxy_port} · SOCKS5 :${rp.socks5_port} · Transparent :${rp.transparent_port}${raNote}`));
      }
      const entries = (st.manifest && st.manifest.entries) || [];
      if (!entries.length) {
        mBox.appendChild(el('div', 'muted', 'No host installations or system alterations currently tracked in manifest.json.'));
      } else {
        const tbl = el('table', 'data-table');
        const tb = el('tbody');
        entries.forEach((e) => {
          const tr = el('tr');
          const tdK = el('td');
          const wrap = el('div', 'title-with-tip');
          wrap.appendChild(el('span', 'badge badge-primary', e.kind));
          if (e.requires_root) {
            wrap.appendChild(el('span', 'badge', 'root'));
          }
          const tipInfo = MANIFEST_KIND_TIPS[e.kind] || {
            title: `Tracked Alteration (${e.kind})`,
            body: `Recorded in manifest.json so ${state.brand?.app_name || 'Glasstap'} can revert or uninstall it cleanly.`,
          };
          wrap.appendChild(makeInfoTip(tipInfo.title, tipInfo.body));
          tdK.appendChild(wrap);
          tr.append(tdK, el('td', 'cell-host', e.target), el('td', 'num muted', fmtTime(e.recorded_at)));
          tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        mBox.appendChild(tbl);
      }
    } catch {}
  }

  function getActiveLiveFilters() {
    const q = ($('flow-search') && $('flow-search').value.trim()) || '';
    const host = ($('flow-filter-host') && $('flow-filter-host').value.trim()) || (state.aiLiveFilter && state.aiLiveFilter.host) || '';
    const process = ($('flow-filter-process') && $('flow-filter-process').value) || '';
    const verdict = ($('flow-filter-verdict') && $('flow-filter-verdict').value) || '';
    const rewritten = Boolean($('flow-filter-rewritten') && $('flow-filter-rewritten').checked);
    const lf = state.aiLiveFilter || {};
    return {
      q,
      host,
      process,
      verdict,
      rewritten,
      path: lf.path || '',
      method: lf.method || '',
      dissector: lf.dissector || '',
      status_code: lf.status_code || null,
      min_up: lf.min_up || 0,
    };
  }

  function flowMatchesActiveFilters(flow) {
    const f = getActiveLiveFilters();
    if (f.host && !String(flow.host || '').toLowerCase().includes(f.host.toLowerCase())) return false;
    if (f.path && !String(flow.path || '').toLowerCase().includes(f.path.toLowerCase())) return false;
    if (f.process && !String(flow.process || '').toLowerCase().includes(f.process.toLowerCase())) return false;
    if (f.verdict && String(flow.verdict || '').toUpperCase() !== f.verdict.toUpperCase()) return false;
    if (f.method && String(flow.method || '').toUpperCase() !== f.method.toUpperCase()) return false;
    if (f.dissector && !String(flow.dissector || flow.proto || '').toLowerCase().includes(f.dissector.toLowerCase())) return false;
    if (f.status_code && Number(flow.status_code) !== Number(f.status_code)) return false;
    if (f.rewritten && !(flow.rewrite_count > 0)) return false;
    if (f.min_up > 0 && (flow.req_bytes || 0) < f.min_up) return false;
    if (f.q) {
      const hay = [
        flow.id, flow.process, flow.method, flow.host, flow.path, flow.verdict,
        flow.reason, flow.dissector, flow.proto, flow.req_body_preview, flow.resp_body_preview,
      ].filter(Boolean).join(' ').toLowerCase();
      try {
        if (!new RegExp(f.q, 'i').test(hay)) return false;
      } catch {
        if (!hay.includes(f.q.toLowerCase())) return false;
      }
    }
    return true;
  }

  function renderActiveFilterStrip() {
    const bar = $('live-active-filters-bar');
    const clrBtn = $('btn-live-ai-query-clear');
    const hlBtn = $('btn-flow-highlighted-only');
    const hlCnt = $('flow-hl-count');
    const hlClr = $('btn-flow-clear-highlights');
    const hlTotal = Object.keys(state.aiHighlights || {}).length;
    if (hlBtn && hlCnt) {
      hlCnt.textContent = String(hlTotal);
      hlBtn.classList.toggle('hidden', hlTotal === 0);
      hlBtn.classList.toggle('btn-warn', state.highlightedOnly && hlTotal > 0);
    }
    if (hlClr) hlClr.classList.toggle('hidden', hlTotal === 0);

    const f = getActiveLiveFilters();
    const chips = [];
    if (f.q) chips.push(`search=${f.q}`);
    if (f.host) chips.push(`host=${f.host}`);
    if (f.path) chips.push(`path=${f.path}`);
    if (f.process) chips.push(`process=${f.process}`);
    if (f.verdict) chips.push(`verdict=${f.verdict}`);
    if (f.method) chips.push(`method=${f.method}`);
    if (f.dissector) chips.push(`dissector=${f.dissector}`);
    if (f.status_code) chips.push(`status=${f.status_code}`);
    if (f.rewritten) chips.push('rewritten=true');
    if (f.min_up > 0) chips.push(`min_up>=${f.min_up}`);
    if (state.highlightedOnly && hlTotal > 0) chips.push('highlighted_only=true');

    if (clrBtn) clrBtn.classList.toggle('hidden', chips.length === 0);
    if (!bar) return;
    if (!chips.length) {
      bar.classList.add('hidden');
      bar.textContent = '';
      return;
    }
    bar.classList.remove('hidden');
    bar.textContent = '';
    bar.appendChild(el('strong', '', 'Active Filter (applies to live stream):'));
    chips.forEach((c) => bar.appendChild(el('span', 'ai-filter-chip', c)));
    const resetBtn = el('button', 'btn btn-xs btn-ghost', 'Clear All Filters');
    resetBtn.type = 'button';
    resetBtn.style.marginLeft = 'auto';
    resetBtn.onclick = clearLiveAiQuery;
    bar.appendChild(resetBtn);
    renderAiDrawerContext();
  }

  async function refreshFlows() {
    const f = getActiveLiveFilters();
    const params = new URLSearchParams();
    if (f.q) params.set('q', f.q);
    if (f.host) params.set('host', f.host);
    if (f.process) params.set('process', f.process);
    if (f.verdict) params.set('verdict', f.verdict);
    if (f.rewritten) params.set('rewritten', 'true');
    if (f.path) params.set('path', f.path);
    if (f.method) params.set('method', f.method);
    if (f.dissector) params.set('dissector', f.dissector);
    if (f.status_code) params.set('status_code', String(f.status_code));
    if (f.min_up > 0) params.set('min_up', String(f.min_up));
    params.set('limit', '300');
    renderActiveFilterStrip();
    try {
      const res = await api(`/api/flows?${params.toString()}`);
      state.flows = (res.flows || []).map((fl) => {
        if (fl.total_bytes === undefined) fl.total_bytes = (fl.req_bytes || 0) + (fl.resp_bytes || 0);
        return fl;
      });
      updateProcessFilter(res.processes || []);
      renderFlowsTable();
    } catch {}
  }

  function updateProcessFilter(procs) {
    const sel = $('flow-filter-process');
    const cur = sel.value;
    sel.textContent = '';
    const def = el('option', '', 'All processes');
    def.value = '';
    sel.appendChild(def);
    procs.forEach((p) => {
      const o = el('option', '', p);
      o.value = p;
      sel.appendChild(o);
    });
    sel.value = cur;
  }

  function renderFlowsTable() {
    updateSortHeaders('flows-table', state.flowSort);
    const tbody = $('flows-tbody');
    const q = $('flow-search').value.trim();
    const { key, dir } = state.flowSort;
    const getVal = (f, k) => {
      if (k === 'total_bytes') return (f.req_bytes || 0) + (f.resp_bytes || 0);
      if (k === 'dissector') return f.dissector || f.proto || '';
      return f[k] ?? '';
    };
    const vaultTaintedOnly = Boolean($('flow-filter-vault-tainted') && $('flow-filter-vault-tainted').checked);
    const sourceRows = state.flows.filter((fl) => {
      if (state.highlightedOnly && !state.aiHighlights[fl.id]) return false;
      if (vaultTaintedOnly && !fl.vault_tainted) return false;
      return true;
    });
    const rows = [...sourceRows].sort((a, b) => {
      const av = getVal(a, key);
      const bv = getVal(b, key);
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av).localeCompare(String(bv)) * dir;
    });

    tbody.textContent = '';
    $('flows-empty').classList.toggle('hidden', rows.length > 0);

    for (const f of rows) {
      const tr = document.createElement('tr');
      if (f.id === state.selectedFlowId) tr.classList.add('selected');
      const hl = state.aiHighlights[f.id];
      if (hl && hl.color) {
        tr.classList.add(`hl-${hl.color}`);
      } else if (Array.isArray(f.matched_fingerprints) && f.matched_fingerprints.length && f.matched_fingerprints[0].color) {
        tr.classList.add(`hl-${f.matched_fingerprints[0].color}`);
      }
      tr.addEventListener('click', () => selectFlow(f.id));

      tr.appendChild(el('td', 'num', fmtTime(f.timestamp)));

      const tdProc = el('td');
      appendHighlighted(tdProc, f.process || 'unknown', q);
      if (f.container) tdProc.appendChild(el('span', 'cell-sub', f.container));
      tr.appendChild(tdProc);

      tr.appendChild(el('td', '', f.method));

      const tdHost = el('td', 'cell-host');
      appendHighlighted(tdHost, f.host, q);
      const pathSpan = el('span', 'cell-sub');
      appendHighlighted(pathSpan, f.path, q);
      tdHost.appendChild(pathSpan);
      tr.appendChild(tdHost);

      tr.appendChild(el('td', 'num', f.status_code || '-'));

      const tdVerd = el('td');
      tdVerd.appendChild(verdictBadge(f.verdict));
      if (f.rewrite_count > 0) {
        const rb = el('span', 'badge badge-purple', `RW×${f.rewrite_count}`);
        rb.style.marginLeft = '4px';
        tdVerd.appendChild(rb);
      }
      if (f.pinned) {
        const pb = el('span', 'badge badge-primary', 'PIN');
        pb.style.marginLeft = '4px';
        tdVerd.appendChild(pb);
      }
      if (f.vault_tainted) {
        const vb = el('span', 'badge badge-crit vault-taint-badge', 'VAULT TAINTED');
        vb.style.marginLeft = '4px';
        if (f.vault_taint) {
          vb.title = `Correlated with vault read (${f.vault_taint.vault_name}/${f.vault_taint.path_hint}) via ${f.vault_taint.process_chain}`;
        }
        tdVerd.appendChild(vb);
      }
      if (Array.isArray(f.matched_fingerprints) && f.matched_fingerprints.length) {
        f.matched_fingerprints.slice(0, 2).forEach((fp) => {
          const fb = el('span', 'fp-badge', fp.rule_name || 'FP');
          fb.title = `Fingerprint match (${fp.severity}): ${fp.matched_excerpt || ''}`;
          tdVerd.appendChild(fb);
        });
      }
      if (hl && hl.reason) {
        const hb = el('span', 'hl-reason-badge', hl.reason);
        hb.title = `AI Highlight (${hl.color}): ${hl.reason}`;
        tdVerd.appendChild(hb);
      }
      tr.appendChild(tdVerd);

      const protocolCell = el('td', '', f.dissector || f.proto);
      protocolCell.appendChild(el('span','cell-sub',[categoryLabel(f.dissector_category),f.dissector_operation].filter(Boolean).join(' · ')));
      tr.appendChild(protocolCell);
      tr.appendChild(el('td', 'num', `${fmtBytes(f.req_bytes)} / ${fmtBytes(f.resp_bytes)}`));
      tbody.appendChild(tr);
    }
  }

  async function selectFlow(id) {
    state.selectedFlowId = id;
    renderFlowsTable();
    try {
      const res = await api(`/api/flows/${encodeURIComponent(id)}`);
      if (!res.flow) {
        state.selectedFlow = null;
        $('inspector-empty').classList.add('hidden');
        $('inspector-content').classList.remove('hidden');
        $('insp-method').textContent = 'LOG';
        $('insp-url').textContent = `Archived log summary for ${id}`;
        const b = $('insp-body');
        b.textContent = '';
        b.appendChild(renderLinedCodeBlock(JSON.stringify(res.rewrite_hits || [], null, 2), '', 'rewrite-hits.json'));
        return;
      }
      state.selectedFlow = res.flow;
      renderInspector();
    } catch (e) {
      toast(e.message);
    }
  }

  function categoryLabel(id) {
    return ({ai_inference:'AI inference',ai_metadata:'AI metadata',telemetry:'Telemetry',auth:'Authentication',rpc:'RPC',http:'HTTP / Other',realtime:'Realtime',vcs:'Version control'})[id] || id || 'Unclassified';
  }

  function renderInspector() {
    const f = state.selectedFlow;
    if (!f) return;
    $('inspector-empty').classList.add('hidden');
    $('inspector-content').classList.remove('hidden');
    $('insp-method').textContent = f.method;
    $('insp-url').textContent = `${f.scheme}://${f.host}${f.path}`;
    const categoryControl = $('insp-category');
    if (categoryControl) { categoryControl.value = f.dissection?.category || 'http'; categoryControl.onchange = async () => {
      try { await api('/api/flows/'+encodeURIComponent(f.id)+'/classification',{method:'POST',body:{category:categoryControl.value}});
        f.dissection = f.dissection || {dissector:'generic'}; f.dissection.category=categoryControl.value; f.dissection.classification_source='user';
        toast('Category saved for this captured flow'); refreshFlows();
      } catch(e) { categoryControl.value=f.dissection?.category || 'http'; toast(e.message); }
    }; }
    $('btn-insp-pin').textContent = f.pinned ? 'Unpin' : 'Pin';
    renderFlowAiWorkbench(f);
    renderAiDrawerContext();

    const body = $('insp-body');
    const q = $('flow-search').value.trim();
    body.textContent = '';

    if (state.activeSubtab === 'overview') {
      const dl = el('dl', 'kv-grid');
      const items = [
        ['Flow ID', f.id],
        ['Timestamp', f.timestamp],
        ['Process', `${f.process} (PID ${f.pid}${f.container ? ', ' + f.container : ''})`],
        ['Verdict', `${f.verdict} (${f.rule_name})`],
        ['Reason', f.reason],
        ['Destination', `${f.host}:${f.dst_port} (${f.dst_ip || 'n/a'})`],
        ['SNI', f.sni || '-'],
        ['Status / Time', `${f.status_code} · ${f.duration_ms} ms`],
        ['Transfer', `Up ${fmtBytes(f.req_bytes)} / Down ${fmtBytes(f.resp_bytes)}`],
        ['DLP Alerts', (f.dlp_alerts && f.dlp_alerts.length) ? f.dlp_alerts.join(', ') : 'None'],
        ['Rewrites', String((f.rewrites || []).length)],
      ];
      items.forEach(([k, v]) => {
        dl.appendChild(el('dt', '', k));
        const dd = el('dd');
        appendHighlighted(dd, v, q);
        dl.appendChild(dd);
      });
      body.appendChild(dl);

      const dlRow = el('div', 'btn-row mt-12');
      const dlReq = el('button', 'btn btn-xs', 'Download Request Body');
      dlReq.onclick = () => downloadFlowBody(f.id, 'req');
      const dlResp = el('button', 'btn btn-xs', 'Download Response Body');
      dlResp.onclick = () => downloadFlowBody(f.id, 'resp');
      dlRow.append(dlReq, dlResp);
      body.appendChild(dlRow);
    } else if (state.activeSubtab === 'dissected') {
      const topRow = el('div', 'btn-row wrap mb-8');
      if (f.dissection) {
        topRow.appendChild(el('span', 'badge badge-primary', `Decoder: ${f.dissection.dissector || 'generic'}`));
        if (f.dissection.summary) topRow.appendChild(el('span', 'muted', f.dissection.summary));
      } else {
        topRow.appendChild(el('span', 'muted', 'No Tier 1 L7 dissection available for this flow.'));
      }

      const sharkdAvail = !!(state.meta && state.meta.sharkd_available);
      const deepBtn = el('button', 'btn btn-xs btn-primary', 'Deep Dissect with Wireshark (sharkd)');
      deepBtn.style.marginLeft = 'auto';
      if (!sharkdAvail) {
        deepBtn.disabled = true;
        deepBtn.title = 'Wireshark sharkd not installed on host. Glasstap remains 100% functional via Tier 1 Rust dissectors. Install via `sudo apt install tshark` (see System Doctor).';
      }
      const tier2Container = el('div', 'mt-12');
      deepBtn.onclick = () => withButtonLoading(deepBtn, 'Running sharkd...', async () => {
        try {
          const res = await api(`/api/flows/${encodeURIComponent(f.id)}/deep-dissect`, { method: 'POST' });
          f.tier2_sharkd = res.tier2;
          renderTier2WiresharkTree(tier2Container, res.tier2);
        } catch (e) {
          tier2Container.textContent = '';
          tier2Container.appendChild(el('div', 'status-banner err', e.message));
        }
      });
      topRow.appendChild(deepBtn);
      body.appendChild(topRow);

      if (!sharkdAvail) {
        body.appendChild(el('div', 'status-banner warn mb-8', 'Tier 2 Wireshark (sharkd) is unavailable on this host — Tier 1 fast Rust dissectors remain 100% active. Install tshark/wireshark-common to enable on-demand deep dissection (see Control Center → System Doctor).'));
      }
      if (f.dissection) {
        body.appendChild(renderJsonTree(f.dissection, q, 0));
      }
      if (f.tier2_sharkd) {
        renderTier2WiresharkTree(tier2Container, f.tier2_sharkd);
      }
      body.appendChild(tier2Container);
    } else if (state.activeSubtab === 'request') {
      body.appendChild(renderHeadersTable(f.req_headers, q));
      body.appendChild(renderLinedCodeBlock(f.req_body_preview, q, {
        title: 'Request Body',
        headers: f.req_headers,
        totalBytes: f.req_bytes,
        flowId: f.id,
        part: 'req',
      }));
      if (f.dissection && /gRPC|Connect-RPC/i.test(f.dissection.protocol || '') && f.dissection.decoded_request) {
        body.appendChild(el('h3', '', 'Decoded gRPC request (rendered)'));
        body.appendChild(renderJsonTree(f.dissection.decoded_request, q, 0));
      }
    } else if (state.activeSubtab === 'response') {
      if(f.dissection?.delivered_response){
        body.appendChild(el('div','status-banner warn',`Captured upstream response (HTTP ${f.dissection.upstream_status_code}). Client received a local response (HTTP ${f.dissection.delivered_response.status}).`));
        const delivered=document.createElement('details');delivered.appendChild(el('summary','','Response delivered to client'));delivered.appendChild(renderJsonTree(f.dissection.delivered_response,q,0));body.appendChild(delivered);
      }
      body.appendChild(renderHeadersTable(f.resp_headers, q));
      body.appendChild(renderLinedCodeBlock(f.resp_body_preview, q, {
        title: 'Response Body',
        headers: f.resp_headers,
        totalBytes: f.resp_bytes,
        flowId: f.id,
        part: 'resp',
      }));
      if (f.dissection && /gRPC|Connect-RPC/i.test(f.dissection.protocol || '') && f.dissection.decoded_response) {
        body.appendChild(el('h3', '', 'Decoded gRPC response (rendered)'));
        body.appendChild(renderJsonTree(f.dissection.decoded_response, q, 0));
      }
    } else if (state.activeSubtab === 'rewrites') {
      const rws = f.rewrites || [];
      if (!rws.length) {
        body.appendChild(el('p', 'muted', 'No Match & Act rules modified this flow.'));
      } else {
        rws.forEach((h) => {
          const box = el('div', 'dissector-item mt-8');
          const top = el('div', 'dissector-item-head');
          top.append(el('strong', '', h.rule_name), el('span', 'badge badge-purple', `${h.direction} · ${h.part} · ×${h.count}`));
          box.appendChild(top);
          const fakeDiff = `@@ -1,1 +1,1 @@\n-${h.before_snippet}\n+${h.after_snippet}`;
          box.appendChild(renderDiffViewer({ filePath: `${h.direction}/${h.part} (${h.rule_name})`, diffText: fakeDiff }));
          body.appendChild(box);
        });
      }
    } else if (state.activeSubtab === 'replay') {
      const form = el('div', 'form-grid');
      const r1 = el('div', 'form-row');
      const lblMethod = el('label', '', 'Method');
      const inpMethod = document.createElement('input');
      inpMethod.type = 'text';
      inpMethod.value = f.method || 'GET';
      lblMethod.appendChild(inpMethod);

      const lblScheme = el('label', '', 'Scheme');
      const selScheme = document.createElement('select');
      ['https', 'http'].forEach((s) => {
        const o = el('option', '', s);
        o.value = s;
        if ((f.scheme || 'https') === s) o.selected = true;
        selScheme.appendChild(o);
      });
      lblScheme.appendChild(selScheme);
      r1.append(lblMethod, lblScheme);

      const r2 = el('div', 'form-row');
      const lblHost = el('label', '', 'Host');
      const inpHost = document.createElement('input');
      inpHost.type = 'text';
      inpHost.value = f.host || '';
      lblHost.appendChild(inpHost);

      const lblPort = el('label', '', 'Port');
      const inpPort = document.createElement('input');
      inpPort.type = 'number';
      inpPort.value = String(f.dst_port || (f.scheme === 'http' ? 80 : 443));
      lblPort.appendChild(inpPort);
      r2.append(lblHost, lblPort);

      const lblPath = el('label', '', 'Path');
      const inpPath = document.createElement('input');
      inpPath.type = 'text';
      inpPath.value = f.path || '/';
      lblPath.appendChild(inpPath);

      const lblHdrs = el('label', '', 'Headers (one per line, Key: Value)');
      const taHdrs = document.createElement('textarea');
      taHdrs.rows = 6;
      taHdrs.spellcheck = false;
      taHdrs.value = (f.req_headers || []).map((h) => `${h[0]}: ${h[1]}`).join('\n');
      lblHdrs.appendChild(taHdrs);

      const lblBody = el('label', '', 'Request Body');
      const origReqPreview = f.req_body_preview || '';
      const origReqB64 = f.req_body_b64 || '';
      const taBody = document.createElement('textarea');
      taBody.rows = 8;
      taBody.spellcheck = false;
      taBody.value = origReqPreview;
      lblBody.appendChild(taBody);
      if (origReqB64) {
        lblBody.appendChild(el('span', 'muted small', 'Binary/gRPC bytes are preserved from the capture while this textarea is unmodified.'));
      }

      const btnRow = el('div', 'btn-row mt-8');
      const sendBtn = el('button', 'btn btn-sm btn-primary', 'Send Replay');
      const resBox = el('div', 'mt-12');
      btnRow.appendChild(sendBtn);

      sendBtn.onclick = () => withButtonLoading(sendBtn, 'Sending...', async () => {
        resBox.textContent = '';
        try {
          const reqHeaders = taHdrs.value
            .split('\n')
            .map((l) => l.trim())
            .filter(Boolean)
            .map((l) => {
              const idx = l.indexOf(':');
              return idx === -1 ? [l, ''] : [l.slice(0, idx).trim(), l.slice(idx + 1).trim()];
            });
          const preserveCapturedBytes = !!(origReqB64 && taBody.value === origReqPreview);
          const reqCt = reqHeaders
            .filter(([k]) => k.toLowerCase() === 'content-type')
            .map(([, v]) => v)
            .join(' ');
          const replayPayload = {
            method: inpMethod.value.trim() || 'GET',
            scheme: selScheme.value,
            host: inpHost.value.trim(),
            port: Number(inpPort.value) || 443,
            path: inpPath.value.trim() || '/',
            headers: reqHeaders,
            prefer_h2: (f.proto === 'HTTP/2') || /application\/(grpc|connect\+)/i.test(reqCt),
          };
          if (preserveCapturedBytes) replayPayload.body_b64 = origReqB64;
          else replayPayload.body_text = taBody.value;
          const res = await api('/api/flows/replay', {
            method: 'POST',
            body: replayPayload,
          });
          const card = el('div', 'panel-card');
          const hd = el('div', 'card-head');
          hd.appendChild(el('h2', '', `Replay Response (HTTP ${res.status_code})`));
          card.appendChild(hd);
          card.appendChild(renderHeadersTable(res.headers || [], ''));
          card.appendChild(renderLinedCodeBlock(res.body_preview || '', '', {
            title: 'Response Body',
            headers: res.headers || [],
          }));
          if (res.dissection) {
            card.appendChild(el('h3', '', 'Decoded response (rendered)'));
            card.appendChild(renderJsonTree(res.dissection, '', 0));
          }
          resBox.appendChild(card);
        } catch (e) {
          resBox.appendChild(el('div', 'status-banner err', e.message));
        }
      });

      form.append(r1, r2, lblPath, lblHdrs, lblBody, btnRow, resBox);
      body.appendChild(form);
    }
  }

  function renderHeadersTable(headers, q) {
    const wrap = el('div');
    if (!headers || !headers.length) {
      wrap.appendChild(el('p', 'muted', 'No headers captured.'));
      return wrap;
    }
    const tbl = el('table', 'data-table');
    const tb = el('tbody');
    headers.forEach(([k, v]) => {
      const tr = el('tr');
      const tdK = el('td', 'tree-key');
      appendHighlighted(tdK, k, q);
      const tdV = el('td', 'tree-val');
      appendHighlighted(tdV, v, q);
      tr.append(tdK, tdV);
      tb.appendChild(tr);
    });
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    return wrap;
  }

  function renderJsonTree(val, q, depth) {
    const container = el('div', depth > 0 ? 'tree-node' : 'mt-12');
    if (val === null || typeof val !== 'object') {
      const sp = el('span', 'tree-val');
      appendHighlighted(sp, JSON.stringify(val), q);
      container.appendChild(sp);
      return container;
    }
    const entries = Array.isArray(val) ? val.map((v, i) => [`[${i}]`, v]) : Object.entries(val);
    for (const [k, v] of entries) {
      const row = el('div');
      if (v !== null && typeof v === 'object') {
        const det = document.createElement('details');
        det.open = depth < 2;
        const sum = document.createElement('summary');
        sum.appendChild(el('span', 'tree-key', k));
        sum.appendChild(el('span', 'muted', Array.isArray(v) ? ` [${v.length}]` : ` {${Object.keys(v).length}}`));
        det.appendChild(sum);
        det.appendChild(renderJsonTree(v, q, depth + 1));
        row.appendChild(det);
      } else {
        row.appendChild(el('span', 'tree-key', `${k}: `));
        const vs = el('span', 'tree-val');
        appendHighlighted(vs, String(v), q);
        row.appendChild(vs);
      }
      container.appendChild(row);
    }
    return container;
  }

  function buildCurl(f) {
    const parts = [`curl -X ${f.method}`];
    (f.req_headers || []).forEach(([k, v]) => {
      if (k.toLowerCase() === 'content-length') return;
      parts.push(`-H '${k.replace(/'/g, "'\\''")}: ${v.replace(/'/g, "'\\''")}'`);
    });
    if (f.req_body_preview) {
      parts.push(`--data-raw '${f.req_body_preview.replace(/'/g, "'\\''")}'`);
    }
    parts.push(`'${f.scheme}://${f.host}${f.path}'`);
    return parts.join(' \\\n  ');
  }

  async function downloadFlowBody(id, dir) {
    try {
      const res = await fetch(`/api/flows/${encodeURIComponent(id)}/download/${dir}`, {
        headers: { Authorization: `Bearer ${state.token}` },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${id}-${dir}.bin`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      toast(`Download failed: ${e.message}`);
    }
  }

  /* ---------- Collapsible Raw LLM Inspector (Closed by Default) ---------- */
  function renderRawLlmInspector(meta) {
    if (!meta) return el('span', 'hidden');
    const det = document.createElement('details');
    det.className = 'raw-llm-inspector';
    det.open = false;

    const sum = document.createElement('summary');
    const provLabel = meta.provider_name || meta.api || 'LLM';
    const modLabel = meta.model || 'default';
    const latLabel = typeof meta.latency_ms === 'number' ? `${meta.latency_ms} ms` : '-';
    const left = el('span', '', `Raw LLM Inspector · ${provLabel} (${modLabel}) · ${latLabel}`);
    const badgeText = meta.source === 'llm'
      ? 'LIVE LLM'
      : (meta.source === 'llm_error' ? 'LLM ERROR' : 'LOCAL ENGINE');
    const badgeClass = meta.source === 'llm_error' ? 'badge badge-danger' : 'badge';
    const right = el('span', badgeClass, badgeText);
    sum.append(left, right);
    det.appendChild(sum);

    const body = el('div', 'raw-llm-inspector-body');
    const metaGrid = el('div', 'raw-llm-meta-grid');
    metaGrid.appendChild(el('span', 'badge badge-primary', `Provider: ${provLabel}`));
    if (meta.api) metaGrid.appendChild(el('span', 'badge', `API: ${meta.api}`));
    metaGrid.appendChild(el('span', 'badge badge-purple', `Model: ${modLabel}`));
    metaGrid.appendChild(el('span', 'badge', `Latency: ${latLabel}`));
    if (meta.http_status) {
      metaGrid.appendChild(el('span', meta.http_status < 300 ? 'badge badge-ok' : 'badge badge-danger', `HTTP ${meta.http_status}`));
    }
    if (meta.usage && typeof meta.usage === 'object') {
      const pt = meta.usage.prompt_tokens ?? meta.usage.input_tokens ?? '-';
      const ct = meta.usage.completion_tokens ?? meta.usage.output_tokens ?? '-';
      const tt = meta.usage.total_tokens ?? '-';
      metaGrid.appendChild(el('span', 'badge', `Tokens: in=${pt} / out=${ct} / total=${tt}`));
    }

    const rawStr = typeof meta.raw_text === 'string' && meta.raw_text.trim()
      ? meta.raw_text
      : JSON.stringify(meta.raw_response || meta, null, 2);
    let formattedRaw = rawStr;
    try {
      formattedRaw = JSON.stringify(JSON.parse(rawStr), null, 2);
    } catch {}

    const cpBtn = el('button', 'btn btn-xs btn-ghost', 'Copy Raw Response');
    cpBtn.type = 'button';
    cpBtn.onclick = (ev) => {
      ev.stopPropagation();
      copyText(formattedRaw, 'Raw LLM response copied');
    };
    metaGrid.appendChild(cpBtn);
    body.appendChild(metaGrid);

    if (meta.request_url) {
      body.appendChild(el('div', 'muted', `Endpoint: ${meta.request_url}`));
    }
    if (meta.thinking) {
      body.appendChild(el('div', 'helper-label', 'Model Reasoning / Thinking:'));
      body.appendChild(el('pre', 'raw-llm-pre', meta.thinking));
    }
    body.appendChild(el('div', 'helper-label', 'Exact Raw Model Response:'));
    body.appendChild(el('pre', 'raw-llm-pre', formattedRaw));
    det.appendChild(body);
    return det;
  }

  /* ---------- Universal Pre-Execution Confirmation & Post-Action Audit + Deep Links ---------- */
  function navigateDeepLink(hashStr) {
    if (!hashStr) return;
    const clean = hashStr.startsWith('#') ? hashStr : `#${hashStr}`;
    if (window.location.hash !== clean) {
      history.pushState(null, '', clean);
    }
    applyUrlHashState();
  }

  async function applyUrlHashState() {
    const raw = (window.location.hash || '').replace(/^#/, '');
    if (!raw) return;
    const params = new URLSearchParams(raw);
    const tab = params.get('tab');
    const flowId = params.get('flow');
    const subtab = params.get('subtab');
    const batchId = params.get('batch');
    const ruleId = params.get('rule');
    const pcapFile = params.get('file');
    const pcapFilter = params.get('filter');

    if (batchId) state.focusedBatchId = batchId;
    if (ruleId) state.focusedRuleId = ruleId;

    if (tab) {
      switchTab(tab);
    }
    if (subtab) {
      state.activeSubtab = subtab;
      document.querySelectorAll('.subtab-btn').forEach((x) => x.classList.toggle('active', x.dataset.subtab === subtab));
    }
    if (flowId) {
      await selectFlow(flowId);
    }
    if (tab === 'rewrites' && (batchId || ruleId)) {
      await refreshRewrites();
      setTimeout(() => {
        const row = document.querySelector('#rewrites-tbody tr.ai-batch-focused');
        if (row) row.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 120);
    }
    if (tab === 'pcap') {
      await refreshPcapFiles(pcapFile || undefined);
      if (pcapFilter && $('pcap-filter')) {
        $('pcap-filter').value = pcapFilter;
      }
      if (pcapFile) {
        loadPcapFrames();
      }
    }
  }

  function recordPostActionAudit({ whatWasDone, targetModule, targetFile, deepLinks = [], showModalSummary = false }) {
    const bar = $('post-action-audit-bar');
    if (bar) {
      bar.textContent = '';
      bar.classList.remove('hidden');
      const left = el('div', 'btn-row wrap');
      left.appendChild(el('span', 'badge badge-ok', 'ACTION COMPLETED'));
      left.appendChild(el('strong', '', whatWasDone));
      left.appendChild(el('span', 'muted', `Module: ${targetModule}${targetFile ? ` (${targetFile})` : ''}`));
      bar.appendChild(left);

      const right = el('div', 'btn-row wrap');
      deepLinks.forEach((dl) => {
        const btn = el('button', 'deep-link-btn', dl.label);
        btn.type = 'button';
        btn.onclick = () => {
          closeModal();
          navigateDeepLink(dl.hash);
        };
        right.appendChild(btn);
      });
      const dismiss = el('button', 'btn btn-xs btn-ghost', 'Dismiss');
      dismiss.type = 'button';
      dismiss.onclick = () => bar.classList.add('hidden');
      right.appendChild(dismiss);
      bar.appendChild(right);
    }

    if (showModalSummary) {
      $('modal-title').textContent = 'Action Completed — Post-Execution Audit';
      const mb = $('modal-body');
      mb.textContent = '';
      const box = el('div', 'confirm-summary-box');
      const r1 = el('div', 'btn-row wrap');
      r1.append(el('span', 'badge badge-ok', 'APPLIED'), el('strong', '', whatWasDone));
      box.appendChild(r1);
      box.appendChild(el('div', 'muted', `Target Module: ${targetModule}`));
      if (targetFile) box.appendChild(el('div', 'muted', `Modified File: ${targetFile}`));
      mb.appendChild(box);

      if (deepLinks.length) {
        const dlWrap = el('div', 'helper-box mt-12');
        dlWrap.appendChild(el('div', 'helper-label mb-8', 'Deep Links — Jump Directly to Affected Resource:'));
        const row = el('div', 'btn-row wrap');
        deepLinks.forEach((dl) => {
          const btn = el('button', 'deep-link-btn', `${dl.label} (${dl.hash})`);
          btn.type = 'button';
          btn.onclick = () => {
            closeModal();
            navigateDeepLink(dl.hash);
          };
          row.appendChild(btn);
        });
        dlWrap.appendChild(row);
        mb.appendChild(dlWrap);
      }
      const mf = $('modal-foot');
      mf.textContent = '';
      const doneBtn = el('button', 'btn btn-sm btn-primary', 'Done');
      doneBtn.onclick = closeModal;
      mf.appendChild(doneBtn);
      $('modal-backdrop').classList.remove('hidden');
    }
  }

  function openUniversalConfirmModal({
    title,
    actionType,
    targetModule,
    targetFile,
    summaryText,
    safetyNote,
    diffText,
    rulesPreview,
    extraNode,
    confirmLabel = 'Confirm & Apply',
    onConfirm,
  }) {
    $('modal-title').textContent = title || 'Confirm Planned Alteration';
    const mb = $('modal-body');
    mb.textContent = '';

    const summaryBox = el('div', 'confirm-summary-box');
    const badgeRow = el('div', 'btn-row wrap');
    badgeRow.appendChild(el('span', 'badge badge-purple', actionType || 'STATE ALTERATION'));
    badgeRow.appendChild(el('span', 'badge badge-primary', `Module: ${targetModule || (state.brand?.app_name || 'Glasstap')}`));
    if (targetFile) badgeRow.appendChild(el('code', 'file-path-val', targetFile));
    summaryBox.appendChild(badgeRow);
    if (summaryText) summaryBox.appendChild(el('div', '', summaryText));
    if (safetyNote) summaryBox.appendChild(el('div', 'muted', safetyNote));
    mb.appendChild(summaryBox);

    if (Array.isArray(rulesPreview) && rulesPreview.length) {
      mb.appendChild(el('div', 'helper-label mt-8 mb-8', `Planned Match & Act Rules (${rulesPreview.length}):`));
      const tbl = el('table', 'data-table');
      const thead = el('thead');
      const htr = el('tr');
      ['State', 'Rule Name', 'Scope', 'Target', 'Pattern -> Replacement'].forEach((h) => htr.appendChild(el('th', '', h)));
      thead.appendChild(htr);
      const tb = el('tbody');
      rulesPreview.forEach((r) => {
        const actLow = (r.action || 'replace').toLowerCase();
        const isBlock = actLow === 'block';
        const isSinkhole = actLow === 'sinkhole';
        const tr = el('tr');
        const tdState = el('td');
        tdState.appendChild(el('span', r.enabled ? 'badge badge-ok' : 'badge badge-purple', r.enabled ? 'ACTIVE' : 'STAGED (INACTIVE)'));
        const actBadge = el('span', isBlock ? 'badge badge-danger' : (isSinkhole ? 'badge badge-purple' : 'badge badge-primary'), isBlock ? 'BLOCK' : (isSinkhole ? 'SINKHOLE' : 'REPLACE'));
        actBadge.style.marginLeft = '4px';
        tdState.appendChild(actBadge);
        tr.appendChild(tdState);
        const tdN = el('td');
        tdN.appendChild(el('strong', '', r.name));
        if (r.description) tdN.appendChild(el('span', 'cell-sub', r.description));
        tr.appendChild(tdN);
        tr.appendChild(el('td', 'cell-host', `${r.process || '*'} / ${r.host || '*'} / ${r.path || '*'}`));
        tr.appendChild(el('td', '', `${r.direction}/${r.part} (${r.match_type})`));
        tr.appendChild(el('td', 'cell-host', isBlock ? `${r.pattern} -> [BLOCKED]` : (isSinkhole ? `${r.pattern} -> [SINKHOLED 200 OK]` : `${r.pattern} -> ${r.replacement}`)));
        tb.appendChild(tr);
      });
      tbl.append(thead, tb);
      mb.appendChild(tbl);
    }

    if (diffText) {
      mb.appendChild(el('p', 'muted mt-12', 'Unified diff preview:'));
      mb.appendChild(renderDiffViewer({ filePath: targetFile || 'config', diffText }));
    }
    if (extraNode) {
      mb.appendChild(extraNode);
    }

    const mf = $('modal-foot');
    mf.textContent = '';
    const cancel = el('button', 'btn btn-sm', 'Cancel');
    cancel.onclick = closeModal;
    const confirmBtn = el('button', 'btn btn-sm btn-primary', confirmLabel);
    confirmBtn.onclick = async () => withButtonLoading(confirmBtn, 'Applying...', async () => {
      await onConfirm();
    });
    mf.append(cancel, confirmBtn);
    $('modal-backdrop').classList.remove('hidden');
  }

  function isSyntheticPolicyRuleName(name) {
    const s = (name || '').trim().toLowerCase();
    return !s || [
      'default_allow',
      'default_block',
      'default_action',
      'disabled',
      'auto_passthrough',
      'ignore_hosts',
      'non_http_passthrough',
      'server_speaks_first',
      'raw_tcp',
      'http_only',
      'tls_handshake',
    ].includes(s) || s.startsWith('mitigation:');
  }

  function isEphemeralContainerLabel(name) {
    const s = (name || '').trim().toLowerCase();
    return s.startsWith('net:') || s.startsWith('bridge:');
  }

  function resolvePolicyTargetService(ruleName, processName) {
    if (!isSyntheticPolicyRuleName(ruleName)) return ruleName;
    if (!isSyntheticPolicyRuleName(processName) && !isEphemeralContainerLabel(processName)) return processName;
    return 'global';
  }

  async function openPolicyPreview(service, domain, action, processName, dstIp, pathPattern) {
    try {
      const polRes = await api('/api/policy').catch(() => null);
      const services = (polRes && polRes.policy && Array.isArray(polRes.policy.services))
        ? polRes.policy.services
        : [];
      const initialSvc = resolvePolicyTargetService(service, processName);
      const cleanProc = !isSyntheticPolicyRuleName(processName) ? (processName || '').trim() : '';

      const renderPreviewInModal = async (targetSvc, targetProc, targetDomain, targetAction, targetPath) => {
        const p = await api('/api/policy/preview', {
          method: 'POST',
          body: {
            service: targetSvc,
            domain: targetDomain,
            action: targetAction,
            process: targetProc || null,
            dst_ip: dstIp || null,
            path_pattern: targetPath || null,
          },
        });
        const policyPath = (state.meta && state.meta.paths && state.meta.paths.policy_file) || 'egress.yaml';

        const scopeBox = el('div', 'helper-box mt-8');
        scopeBox.appendChild(el('div', 'helper-label mb-8', 'Rule Scope & Target Service (switch between Global or specific process/service):'));
        const formGrid = el('div', 'form-grid');
        const r1 = el('div', 'form-row-3');

        const mkField = (labelTxt, ctrl) => {
          const l = el('label');
          l.appendChild(el('span', '', labelTxt));
          l.appendChild(ctrl);
          return l;
        };

        const scopeSel = el('select');
        const optGlobal = el('option', '', 'Global — All Processes & Services (*)');
        optGlobal.value = 'global';
        scopeSel.appendChild(optGlobal);
        if (cleanProc && !services.some((s) => s.name.toLowerCase() === cleanProc.toLowerCase())) {
          const optProc = el('option', '', `Process: ${cleanProc} (create/match service)`);
          optProc.value = cleanProc;
          scopeSel.appendChild(optProc);
        }
        services.forEach((s) => {
          const procs = (s.match && Array.isArray(s.match.processes) && s.match.processes.length)
            ? ` [processes: ${s.match.processes.join(', ')}]`
            : '';
          const o = el('option', '', `Service: ${s.name}${procs}`);
          o.value = s.name;
          scopeSel.appendChild(o);
        });
        const optCustom = el('option', '', '+ Custom Service / Process...');
        optCustom.value = '__custom__';
        scopeSel.appendChild(optCustom);

        const knownMatch = Array.from(scopeSel.options).find((o) => o.value.toLowerCase() === (targetSvc || '').toLowerCase());
        scopeSel.value = knownMatch ? knownMatch.value : '__custom__';

        const customSvcInp = el('input');
        customSvcInp.type = 'text';
        customSvcInp.placeholder = 'e.g. qa or global';
        customSvcInp.value = targetSvc || 'global';

        const customProcInp = el('input');
        customProcInp.type = 'text';
        customProcInp.placeholder = 'e.g. qa, node (blank/* = all)';
        customProcInp.value = targetSvc === 'global' ? '' : (targetProc || '');

        const actSel = el('select');
        [
          ['block', 'Block Domain'],
          ['allow', 'Allow Domain'],
          ['sinkhole', 'Sinkhole Domain (Synthetic 200 OK)'],
          ['block_path', 'Block URI Path'],
          ['sinkhole_path', 'Sinkhole URI Path (Synthetic 200 OK)'],
          ['remove', 'Remove Domain / Path from Rule'],
        ].forEach(([val, txt]) => {
          const o = el('option', '', txt);
          o.value = val;
          if (val === targetAction) o.selected = true;
          actSel.appendChild(o);
        });

        const domInp = el('input');
        domInp.type = 'text';
        domInp.placeholder = 'e.g. metrics.example.org or *.sentry.io';
        domInp.value = targetDomain || '';

        const pathInp = el('input');
        pathInp.type = 'text';
        pathInp.placeholder = 'URI path pattern (for block_path)';
        pathInp.value = targetPath || '';

        const r2 = el('div', 'form-row-3');
        r1.append(
          mkField('Scope Preset', scopeSel),
          mkField('Service Name (or global)', customSvcInp),
          mkField('Process Matcher (optional)', customProcInp)
        );
        r2.append(
          mkField('Action', actSel),
          mkField('Domain / Wildcard', domInp),
          mkField('URI Path Pattern (optional)', pathInp)
        );

        const updatePreviewBtn = el('button', 'btn btn-xs btn-primary mt-8', 'Update Diff Preview');
        updatePreviewBtn.type = 'button';
        scopeSel.onchange = () => {
          if (scopeSel.value === 'global') {
            customSvcInp.value = 'global';
            customProcInp.value = '';
            renderPreviewInModal('global', '', domInp.value.trim(), actSel.value, pathInp.value.trim());
          } else if (scopeSel.value !== '__custom__') {
            customSvcInp.value = scopeSel.value;
            const matchedSvc = services.find((s) => s.name === scopeSel.value);
            customProcInp.value = (matchedSvc && matchedSvc.match && matchedSvc.match.processes && matchedSvc.match.processes[0]) || scopeSel.value;
            renderPreviewInModal(customSvcInp.value.trim(), customProcInp.value.trim(), domInp.value.trim(), actSel.value, pathInp.value.trim());
          }
        };
        actSel.onchange = () => {
          renderPreviewInModal(customSvcInp.value.trim() || 'global', customProcInp.value.trim(), domInp.value.trim(), actSel.value, pathInp.value.trim());
        };
        updatePreviewBtn.onclick = () => {
          renderPreviewInModal(customSvcInp.value.trim() || 'global', customProcInp.value.trim(), domInp.value.trim(), actSel.value, pathInp.value.trim());
        };

        formGrid.append(r1, r2, updatePreviewBtn);
        scopeBox.appendChild(formGrid);

        const cliNode = el('div', 'mt-12');
        cliNode.appendChild(scopeBox);
        cliNode.appendChild(el('p', 'muted mt-12', 'Verification command:'));
        cliNode.appendChild(el('pre', 'code-block', p.snippets.verify_cli));

        const scopeLabel = p.service === 'global' ? 'GLOBAL (All Processes & Services)' : `Service '${p.service}'`;
        openUniversalConfirmModal({
          title: `Confirm Policy Change: ${targetAction.toUpperCase()} ${targetPath || targetDomain} (${scopeLabel})`,
          actionType: `POLICY_${targetAction.toUpperCase()}`,
          targetModule: 'Policy & Guard',
          targetFile: policyPath,
          summaryText: `Update ${scopeLabel} to ${targetAction.toUpperCase()} ${targetPath || targetDomain}.`,
          safetyNote: 'A timestamped backup of egress.yaml will be saved automatically before applying.',
          diffText: p.diff,
          extraNode: cliNode,
          confirmLabel: 'Confirm & Apply to Policy',
          onConfirm: async () => {
            try {
              await api('/api/policy', { method: 'PUT', body: { yaml: p.new_yaml } });
              refreshPolicy();
              refreshEndpoints();
              const deepLinks = [{ label: 'Open Policy & Guard', hash: '#tab=policy' }];
              if (state.selectedFlowId) {
                deepLinks.push({ label: `Return to Flow ${state.selectedFlowId}`, hash: `#tab=live&flow=${state.selectedFlowId}` });
              }
              recordPostActionAudit({
                whatWasDone: `Applied Egress Policy ${targetAction.toUpperCase()} on '${targetPath || targetDomain}' for ${scopeLabel}`,
                targetModule: 'Policy & Guard',
                targetFile: policyPath,
                deepLinks,
                showModalSummary: true,
              });
            } catch (e) {
              toast(`Save failed: ${e.message}`);
            }
          },
        });
      };

      await renderPreviewInModal(
        initialSvc,
        initialSvc === 'global' ? '' : cleanProc,
        domain || 'example.com',
        action || 'block',
        pathPattern || ''
      );
    } catch (e) {
      toast(`Preview failed: ${e.message}`);
    }
  }

  function closeModal() {
    $('modal-backdrop').classList.add('hidden');
  }

  async function refreshEndpoints() {
    try {
      const res = await api('/api/endpoints');
      state.endpoints = res.endpoints || [];
      renderEndpointsTable();
    } catch {}
  }

  function renderEndpointsTable() {
    updateSortHeaders('endpoints-table', state.epSort);
    const q = $('ep-search').value.trim().toLowerCase();
    const { key, dir } = state.epSort;
    const rows = state.endpoints
      .filter((e) => !q || `${e.process} ${e.domain} ${e.policy_status}`.toLowerCase().includes(q))
      .sort((a, b) => {
        const av = a[key] ?? '';
        const bv = b[key] ?? '';
        if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
        return String(av).localeCompare(String(bv)) * dir;
      });
    const tb = $('endpoints-tbody');
    tb.textContent = '';
    rows.forEach((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', '', e.process));
      tr.appendChild(el('td', 'cell-host', e.domain));
      const stCls = (e.policy_status === 'ALLOWED' || e.policy_status === 'WHITELISTED') ? 'badge badge-ok'
        : e.policy_status === 'BLOCKED' ? 'badge badge-danger'
        : 'badge badge-warn';
      const tdSt = el('td');
      tdSt.appendChild(el('span', stCls, e.policy_status));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', 'num', e.requests));
      tr.appendChild(el('td', 'num', e.blocked));
      tr.appendChild(el('td', 'num', e.rewritten));
      tr.appendChild(el('td', 'num', e.dlp_alerts));
      tr.appendChild(el('td', 'num', fmtBytes(e.up_bytes)));
      tr.appendChild(el('td', 'num', fmtBytes(e.down_bytes)));
      tr.appendChild(el('td', 'num', e.up_down_ratio.toFixed(2)));
      const tdAct = el('td');
      const rowBtns = el('div', 'btn-row');
      const bAllow = el('button', 'btn btn-xs btn-ok', 'Allow');
      bAllow.onclick = (ev) => { ev.stopPropagation(); openPolicyPreview(resolvePolicyTargetService(e.rule_name, e.process), e.domain, 'allow', e.process); };
      const bBlock = el('button', 'btn btn-xs btn-danger-ghost', 'Block');
      bBlock.onclick = (ev) => { ev.stopPropagation(); openPolicyPreview(resolvePolicyTargetService(e.rule_name, e.process), e.domain, 'block', e.process); };
      rowBtns.append(bAllow, bBlock);
      tdAct.appendChild(rowBtns);
      tr.appendChild(tdAct);
      tb.appendChild(tr);
    });
  }

  async function refreshEgressTemplates() {
    try {
      const res = await api('/api/policy/fixtures');
      state.egressTemplates = res.fixtures || [];
      state.optionalEgressPlugins = res.optional_plugins || [];
      const sel = $('policy-fixture-select');
      if (sel) {
        const prev = sel.value;
        sel.textContent = '';
        const def = el('option', '', '+ Egress Template...');
        def.value = '';
        sel.appendChild(def);
        state.egressTemplates.forEach((t) => {
          const tag = t.builtin ? '' : ' [plugin/custom]';
          const o = el('option', '', `${t.name || t.id}${tag}`);
          o.value = t.id;
          sel.appendChild(o);
        });
        state.optionalEgressPlugins.forEach((p) => {
          if (!state.egressTemplates.some((t) => t.id === p.id)) {
            const o = el('option', '', `${p.name || p.id} [load plugin]`);
            o.value = `plugin:${p.id}`;
            sel.appendChild(o);
          }
        });
        if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
      }
    } catch {}
  }

  async function refreshPolicy() {
    try {
      const res = await api('/api/policy');
      $('policy-editor').value = res.yaml || '';
      policyEditor.setErrorLine(null);
      const v = await api('/api/violations');
      $('violations-log').textContent = (v.lines && v.lines.length) ? v.lines.join('\n') : 'No violations recorded yet.';
      refreshEgressTemplates();
    } catch {}
  }

  function showEditorErrorBanner(bannerEl, errMsg, editorObj) {
    const lineNum = extractLineNumber(errMsg);
    editorObj.setErrorLine(lineNum);
    bannerEl.className = 'status-banner err';
    bannerEl.textContent = '';
    bannerEl.appendChild(document.createTextNode(errMsg));
    if (lineNum) {
      const jBtn = el('button', 'btn btn-xs', `Jump to line ${lineNum}`);
      jBtn.onclick = () => editorObj.jumpToLine(lineNum);
      bannerEl.appendChild(jBtn);
      editorObj.jumpToLine(lineNum);
    }
  }

  async function refreshRewriteTemplates() {
    try {
      const res = await api('/api/rewrites/templates');
      state.rewriteTemplates = res.templates || [];
      const sel = $('rewrite-template-select');
      if (sel) {
        sel.textContent = '';
        const def = el('option', '', '+ From Template...');
        def.value = '';
        sel.appendChild(def);
        state.rewriteTemplates.forEach((t) => {
          const o = el('option', '', t.name || t.id);
          o.value = t.id;
          sel.appendChild(o);
        });
      }
    } catch {}
  }

  async function refreshRewrites() {
    try {
      const [rr, hr] = await Promise.all([api('/api/rewrites'), api('/api/rewrites/hits')]);
      state.rewrites = rr.rules || [];
      renderRewritesTable();
      renderHitsTable(hr.hits || []);
    } catch {}
  }

  function renderAiBatchBanner() {
    const banner = $('rewrites-ai-batch-banner');
    if (!banner) return;
    const aiRules = state.rewrites.filter((r) => r.ai_generated || r.ai_batch_id);
    if (!aiRules.length) {
      banner.classList.add('hidden');
      return;
    }
    const targetBatchId = state.focusedBatchId
      || (aiRules.find((r) => !r.enabled && r.ai_batch_id) || aiRules[0]).ai_batch_id;
    const batchRules = targetBatchId
      ? state.rewrites.filter((r) => r.ai_batch_id === targetBatchId)
      : aiRules;
    const stagedCount = batchRules.filter((r) => !r.enabled).length;
    const topic = (batchRules.find((r) => r.ai_topic) || {}).ai_topic || 'AI Suggested Rules';

    banner.textContent = '';
    banner.classList.remove('hidden');

    const left = el('div', 'btn-row wrap');
    left.appendChild(el('span', 'badge badge-purple', targetBatchId ? `AI BATCH · ${targetBatchId}` : 'AI GENERATED RULES'));
    left.appendChild(el('strong', '', `${batchRules.length} rule(s) for "${topic}"`));
    left.appendChild(el('span', 'muted', stagedCount > 0
      ? `${stagedCount} staged (inactive) — inspect highlighted rows below and activate the ones you want.`
      : 'All rules in this AI batch are currently active.'));
    banner.appendChild(left);

    const right = el('div', 'btn-row wrap');
    if (targetBatchId && stagedCount > 0) {
      const actBtn = el('button', 'btn btn-xs btn-primary', `Activate All in Batch (${stagedCount})`);
      actBtn.onclick = () => confirmActivateAiBatch(targetBatchId, topic, batchRules, true);
      right.appendChild(actBtn);
    } else if (targetBatchId && batchRules.length > 0) {
      const deactBtn = el('button', 'btn btn-xs', 'Stage (Deactivate) Batch');
      deactBtn.onclick = () => confirmActivateAiBatch(targetBatchId, topic, batchRules, false);
      right.appendChild(deactBtn);
    }
    if (state.focusedBatchId || state.focusedRuleId) {
      const clrBtn = el('button', 'btn btn-xs btn-ghost', 'Clear Highlight');
      clrBtn.onclick = () => {
        state.focusedBatchId = null;
        state.focusedRuleId = null;
        renderRewritesTable();
      };
      right.appendChild(clrBtn);
    }
    banner.appendChild(right);
  }

  function confirmActivateAiBatch(batchId, topic, batchRules, enableFlag) {
    const rewritesFile = (state.meta && state.meta.paths && state.meta.paths.rewrites_file) || 'rewrites.yaml';
    const previewRules = batchRules.map((r) => Object.assign({}, r, { enabled: enableFlag }));
    openUniversalConfirmModal({
      title: `${enableFlag ? 'Activate' : 'Deactivate'} AI Rule Batch (${batchId})`,
      actionType: enableFlag ? 'ACTIVATE_AI_RULE_BATCH' : 'STAGE_AI_RULE_BATCH',
      targetModule: 'Match & Act',
      targetFile: rewritesFile,
      summaryText: `${enableFlag ? 'Enable' : 'Stage (disable)'} ${batchRules.length} Match & Act rule(s) from AI batch '${batchId}' ("${topic}").`,
      safetyNote: enableFlag
        ? 'Once activated, these rules will rewrite matching live HTTP/HTTPS traffic in-flight.'
        : 'Staged rules remain saved in rewrites.yaml but do not modify live traffic until re-enabled.',
      rulesPreview: previewRules,
      confirmLabel: enableFlag ? `Confirm & Activate ${batchRules.length} Rule(s)` : 'Confirm & Stage Rules',
      onConfirm: async () => {
        try {
          const res = await api('/api/ai/rewrites/activate-batch', {
            method: 'POST',
            body: { batch_id: batchId, enabled: enableFlag },
          });
          state.focusedBatchId = batchId;
          await refreshRewrites();
          recordPostActionAudit({
            whatWasDone: `${enableFlag ? 'Activated' : 'Staged'} ${res.updated_count} rule(s) in AI batch '${batchId}'`,
            targetModule: 'Match & Act',
            targetFile: res.target_file || rewritesFile,
            deepLinks: [
              { label: `Highlight Batch ${batchId}`, hash: `#tab=rewrites&batch=${batchId}` },
            ],
            showModalSummary: true,
          });
        } catch (e) {
          toast(e.message);
        }
      },
    });
  }

  function renderRewritesTable() {
    renderAiBatchBanner();
    updateSortHeaders('rewrites-table', state.rewriteSort);
    const { key, dir } = state.rewriteSort;
    const sorted = [...state.rewrites].sort((a, b) => {
      // Keep focused AI batch or staged AI rules grouped together at the top when not explicitly re-sorted
      const aFocused = (state.focusedBatchId && a.ai_batch_id === state.focusedBatchId) || (state.focusedRuleId && a.id === state.focusedRuleId) ? 1 : 0;
      const bFocused = (state.focusedBatchId && b.ai_batch_id === state.focusedBatchId) || (state.focusedRuleId && b.id === state.focusedRuleId) ? 1 : 0;
      if (aFocused !== bFocused) return bFocused - aFocused;

      const av = key === 'enabled' ? (a.enabled ? 1 : 0) : (a[key] ?? '');
      const bv = key === 'enabled' ? (b.enabled ? 1 : 0) : (b[key] ?? '');
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av).localeCompare(String(bv)) * dir;
    });
    const tb = $('rewrites-tbody');
    tb.textContent = '';
    sorted.forEach((r) => {
      const tr = el('tr');
      const isAi = !!(r.ai_generated || r.ai_batch_id);
      const isFocused = (state.focusedBatchId && r.ai_batch_id === state.focusedBatchId)
        || (state.focusedRuleId && r.id === state.focusedRuleId);
      if (isAi && !r.enabled) tr.classList.add('ai-staged-row');
      if (isFocused) tr.classList.add('ai-batch-focused');

      const tdEn = el('td');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.checked = !!r.enabled;
      chk.onchange = () => {
        const nextState = chk.checked;
        chk.checked = !nextState; // wait for confirmation modal before mutating
        const rewritesFile = (state.meta && state.meta.paths && state.meta.paths.rewrites_file) || 'rewrites.yaml';
        openUniversalConfirmModal({
          title: `${nextState ? 'Activate' : 'Deactivate'} Match & Act Rule`,
          actionType: nextState ? 'ENABLE_REWRITE_RULE' : 'DISABLE_REWRITE_RULE',
          targetModule: 'Match & Act',
          targetFile: rewritesFile,
          summaryText: `${nextState ? 'Activate' : 'Deactivate'} rule '${r.name}' (${r.direction}/${r.part}).`,
          rulesPreview: [Object.assign({}, r, { enabled: nextState })],
          confirmLabel: nextState ? 'Confirm & Activate Rule' : 'Confirm & Disable Rule',
          onConfirm: async () => {
            try {
              await api('/api/rewrites', { method: 'POST', body: Object.assign({}, r, { enabled: nextState }) });
              state.focusedRuleId = r.id;
              await refreshRewrites();
              recordPostActionAudit({
                whatWasDone: `${nextState ? 'Activated' : 'Disabled'} Match & Act rule '${r.name}'`,
                targetModule: 'Match & Act',
                targetFile: rewritesFile,
                deepLinks: [
                  { label: `Jump to Rule '${r.name}'`, hash: `#tab=rewrites&rule=${r.id}` },
                ],
                showModalSummary: false,
              });
              closeModal();
            } catch (e) {
              toast(e.message);
            }
          },
        });
      };
      tdEn.appendChild(chk);
      tr.appendChild(tdEn);

      const actLow = (r.action || 'replace').toLowerCase();
      const isBlock = actLow === 'block';
      const isSinkhole = actLow === 'sinkhole' || actLow === 'respond';
      const tdName = el('td');
      tdName.appendChild(el('strong', '', r.name));
      const actBadge = el('span', isBlock ? 'badge badge-danger' : (isSinkhole ? 'badge badge-purple' : 'badge badge-primary'), r.action === 'respond' ? 'RESPOND LOCALLY' : (isBlock ? 'BLOCK' : (isSinkhole ? 'SINKHOLE' : 'REPLACE')));
      actBadge.style.marginLeft = '6px';
      tdName.appendChild(actBadge);
      if (r.is_template) {
        const b = el('span', 'badge', 'TEMPLATE');
        b.style.marginLeft = '6px';
        tdName.appendChild(b);
      }
      if (isAi) {
        const aiB = el('span', r.enabled ? 'badge badge-ok' : 'badge badge-purple', r.enabled ? '✨ AI ACTIVE' : '✨ AI STAGED');
        aiB.style.marginLeft = '6px';
        tdName.appendChild(aiB);
      }
      if (r.ai_batch_id) {
        const batchB = el('span', 'badge badge-primary', r.ai_batch_id);
        batchB.style.marginLeft = '4px';
        batchB.title = r.ai_topic ? `Topic: ${r.ai_topic}` : 'AI Batch';
        tdName.appendChild(batchB);
      }
      if (r.description) tdName.appendChild(el('span', 'cell-sub', r.description));
      tr.appendChild(tdName);

      tr.appendChild(el('td', '', r.direction));
      tr.appendChild(el('td', '', r.part));
      tr.appendChild(el('td', '', r.match_type));
      tr.appendChild(el('td', 'cell-host', `${r.process || '*'} / ${r.host || '*'} / ${r.path || '*'}`));
      tr.appendChild(el('td', 'cell-host', isBlock ? `${r.pattern} -> [BLOCKED]` : (isSinkhole ? `${r.pattern} -> [LOCAL ${r.local_response?.status || 200}]` : `${r.pattern} -> ${r.replacement}`)));

      const tdAct = el('td');
      const btns = el('div', 'btn-row');
      const bEdit = el('button', 'btn btn-xs', 'Edit');
      bEdit.onclick = () => openRewriteModal(r, false);
      const bClone = el('button', 'btn btn-xs', 'Copy & Edit');
      bClone.onclick = () => openRewriteModal(r, true);
      const bDel = el('button', 'btn btn-xs btn-danger-ghost', 'Delete');
      bDel.onclick = () => {
        const rewritesFile = (state.meta && state.meta.paths && state.meta.paths.rewrites_file) || 'rewrites.yaml';
        openUniversalConfirmModal({
          title: `Delete Match & Act Rule: ${r.name}`,
          actionType: 'DELETE_REWRITE_RULE',
          targetModule: 'Match & Act',
          targetFile: rewritesFile,
          summaryText: `Permanently delete rule '${r.name}' (${r.id}) from rewrites.yaml.`,
          rulesPreview: [r],
          confirmLabel: 'Confirm Delete',
          onConfirm: async () => {
            try {
              await api(`/api/rewrites/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
              await refreshRewrites();
              recordPostActionAudit({
                whatWasDone: `Deleted Match & Act rule '${r.name}'`,
                targetModule: 'Match & Act',
                targetFile: rewritesFile,
                deepLinks: [{ label: 'Open Match & Act', hash: '#tab=rewrites' }],
                showModalSummary: false,
              });
              closeModal();
            } catch (e) { toast(e.message); }
          },
        });
      };
      btns.append(bEdit, bClone, bDel);
      tdAct.appendChild(btns);
      tr.appendChild(tdAct);
      tb.appendChild(tr);
    });
  }

  function renderHitsTable(hits) {
    const tb = $('hits-tbody');
    tb.textContent = '';
    if (!hits.length) {
      const tr = el('tr');
      const td = el('td', 'muted', 'No rewrite hits recorded yet.');
      td.colSpan = 8;
      tr.appendChild(td);
      tb.appendChild(tr);
      return;
    }
    hits.forEach((h) => {
      const actLow = (h.action || 'replace').toLowerCase();
      const isBlock = actLow === 'block';
      const isSinkhole = actLow === 'sinkhole' || actLow === 'respond';
      const tr = el('tr');
      tr.appendChild(el('td', 'num', fmtTime(h.timestamp)));
      const tdRule = el('td');
      tdRule.appendChild(document.createTextNode(h.rule_name || ''));
      const actB = el('span', isBlock ? 'badge badge-danger' : (isSinkhole ? 'badge badge-purple' : 'badge badge-primary'), actLow === 'respond' ? 'LOCAL RESPONSE' : (isBlock ? 'BLOCKED' : (isSinkhole ? 'SINKHOLE' : 'MODIFIED')));
      actB.style.marginLeft = '6px';
      tdRule.appendChild(actB);
      tr.appendChild(tdRule);
      tr.appendChild(el('td', '', h.process));
      tr.appendChild(el('td', 'cell-host', `${h.host}${h.path}`));
      tr.appendChild(el('td', '', `${h.direction}/${h.part}`));
      tr.appendChild(el('td', 'num', h.count));
      tr.appendChild(el('td', 'cell-host', `${h.before_snippet} -> ${h.after_snippet}`));
      const tdOpen = el('td');
      const btn = el('button', 'btn btn-xs btn-primary', 'Inspect');
      btn.onclick = () => {
        switchTab('live');
        selectFlow(h.flow_id);
      };
      tdOpen.appendChild(btn);
      tr.appendChild(tdOpen);
      tb.appendChild(tr);
    });
  }

  function upsertAiDecisionLocal(item) {
    if (!item || !item.id) return;
    const idx = state.aiDecisions.findIndex((x) => x.id === item.id || x.flow_id === item.flow_id);
    if (idx >= 0) state.aiDecisions[idx] = item;
    else state.aiDecisions.unshift(item);
    if (state.aiDecisions.length > 200) state.aiDecisions.pop();
    renderAiDecisionsTable();
  }

  async function refreshAiDecisions() {
    try {
      const res = await api('/api/ai/decisions');
      state.aiDecisions = res.decisions || [];
      renderAiDecisionsTable();
    } catch {}
  }

  async function addHostToTlsPassthrough(host) {
    if (!host) return;
    const cur = await api('/api/control/settings');
    const list = Array.isArray(cur.ignore_hosts) ? [...cur.ignore_hosts] : [];
    const beforeYaml = `ignore_hosts:\n${list.map((h) => `  - "${h}"`).join('\n')}`;
    if (!list.includes(host)) list.push(host);
    const afterYaml = `ignore_hosts:\n${list.map((h) => `  - "${h}"`).join('\n')}`;
    const diffText = `--- a/config.yaml\n+++ b/config.yaml\n@@ -1,${Math.max(1, list.length - 1)} +1,${list.length} @@\n${beforeYaml}\n+  - "${host}"`;
    const cfgPath = cur.config_file || (state.meta && state.meta.paths && state.meta.paths.config_file) || 'config.yaml';

    openUniversalConfirmModal({
      title: `Confirm TLS SNI Passthrough: ${host}`,
      actionType: 'ADD_TLS_PASSTHROUGH',
      targetModule: 'Control Center (TLS Bypass)',
      targetFile: cfgPath,
      summaryText: `Add '${host}' to ignore_hosts so future HTTPS connections bypass TLS MITM decryption.`,
      diffText,
      confirmLabel: 'Confirm & Add to TLS Passthrough',
      onConfirm: async () => {
        const res = await api('/api/control/settings', {
          method: 'POST',
          body: { ignore_hosts: list },
        });
        await refreshControlStatus();
        const deepLinks = [{ label: 'Open Control Center', hash: '#tab=control' }];
        if (state.selectedFlowId) {
          deepLinks.push({ label: `Return to Flow ${state.selectedFlowId}`, hash: `#tab=live&flow=${state.selectedFlowId}` });
        }
        recordPostActionAudit({
          whatWasDone: `Added '${host}' to TLS SNI Passthrough (ignore_hosts)`,
          targetModule: 'Control Center',
          targetFile: res.config_file || cfgPath,
          deepLinks,
          showModalSummary: true,
        });
      },
    });
  }

  async function runAiDecisionQuickAction(item, action) {
    if (!action) return;
    if (action === 'inspect') {
      switchTab('live');
      selectFlow(item.flow_id);
      return;
    }
    if (action === 'allow') {
      openPolicyPreview(item.process || 'default', item.host, 'allow', item.process);
      return;
    }
    if (action === 'block_domain') {
      openPolicyPreview(item.process || 'default', item.host, 'block', item.process);
      return;
    }
    if (action === 'block_path') {
      openPolicyPreview(item.process || 'default', item.host, 'block_path', item.process, null, item.path);
      return;
    }
    if (action === 'tls_passthrough') {
      try { await addHostToTlsPassthrough(item.host); } catch (e) { toast(e.message); }
      return;
    }
    if (action === 'ai_rewrite') {
      let sampleText = '';
      try {
        const detail = await api(`/api/flows/${encodeURIComponent(item.flow_id)}`);
        if (detail && detail.flow) {
          sampleText = detail.flow.req_body_preview || detail.flow.resp_body_preview || '';
        }
      } catch {}
      openRewriteModal({
        id: '', name: `AI Rule for ${item.host}`, description: item.summary || '',
        enabled: true, is_template: false, direction: 'request', part: 'body',
        match_type: 'plain', pattern: '', replacement: '', case_sensitive: true,
        max_replacements: 0, process: item.process || '', host: item.host || '', path: item.path || '',
      }, false, { flowId: item.flow_id, sample: sampleText });
      return;
    }
    if (action === 'add_fingerprint') {
      openFingerprintModal({
        id: '', name: `Detect ${item.host || 'Pattern'}`, description: item.summary || '',
        enabled: true, severity: 'warn', color: 'amber', part: 'any', match_type: 'plain',
        pattern: item.path && item.path !== '/' ? item.path : (item.host || ''),
        case_sensitive: false, process: item.process || '', host: item.host || '', path: '',
      });
      return;
    }
    if (action === 'dismiss') {
      state.aiDecisions = state.aiDecisions.filter((x) => x.id !== item.id);
      renderAiDecisionsTable();
      toast('Dismissed from view');
      return;
    }
    if (action === 'rerun') {
      try {
        await api('/api/ai/decision/enqueue', { method: 'POST', body: { flow_id: item.flow_id, rule_id: item.rule_id || null } });
        toast(`Re-queued ${item.flow_id} for AI Decision`);
      } catch (e) { toast(e.message); }
    }
  }

  function renderAiDecisionsTable() {
    const tb = $('ai-decisions-tbody');
    const empty = $('ai-decisions-empty');
    const badge = $('tab-ai-count-badge');
    if (!tb) return;

    const total = state.aiDecisions.length;
    if (badge) {
      badge.textContent = String(total);
      badge.classList.toggle('hidden', total === 0);
    }

    tb.textContent = '';
    if (empty) empty.classList.toggle('hidden', total > 0);
    if (!total) return;

    state.aiDecisions.forEach((d) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'num', fmtTime(d.timestamp)));

      const tdSt = el('td');
      const stCls = d.status === 'completed' ? 'badge badge-ok'
        : d.status === 'failed' ? 'badge badge-danger'
        : 'badge badge-primary';
      tdSt.appendChild(el('span', stCls, d.status.toUpperCase()));
      if (d.auto_enforced) {
        const ae = el('span', 'badge badge-purple', 'AUTO-ENFORCED');
        ae.style.marginLeft = '4px';
        tdSt.appendChild(ae);
      }
      if (d.enforced_action_detail) { tdSt.appendChild(el('span', 'cell-sub', d.enforced_action_detail)); }
      tr.appendChild(tdSt);

      const tdRule = el('td');
      tdRule.appendChild(el('span', '', d.rule_name || 'On-Demand'));
      if (d.rule_id) tdRule.appendChild(el('span', 'cell-sub', d.rule_id));
      tr.appendChild(tdRule);

      const tdProc = el('td');
      tdProc.appendChild(document.createTextNode(d.process || '-'));
      tdProc.appendChild(el('span', 'cell-sub', `${d.method} · ${d.flow_id}`));
      tr.appendChild(tdProc);

      const tdHost = el('td', 'cell-host');
      tdHost.appendChild(document.createTextNode(d.host || '-'));
      tdHost.appendChild(el('span', 'cell-sub', d.path || '/'));
      tr.appendChild(tdHost);

      const tdProb = el('td', 'num');
      if (typeof d.suspicion_prob === 'number') {
        const pct = `${(d.suspicion_prob * 100).toFixed(1)}%`;
        const pCls = d.suspicion_prob >= 0.7 ? 'badge badge-danger'
          : d.suspicion_prob >= 0.35 ? 'badge badge-warn'
          : 'badge badge-ok';
        tdProb.appendChild(el('span', pCls, pct));
      } else {
        tdProb.appendChild(el('span', 'muted', '-'));
      }
      tr.appendChild(tdProb);

      const tdRec = el('td');
      if (d.recommended_action) {
        const rCls = d.recommended_action.startsWith('block') ? 'badge badge-danger'
          : d.recommended_action === 'allow' ? 'badge badge-ok'
          : 'badge badge-warn';
        tdRec.appendChild(el('span', rCls, d.recommended_action));
      }
      if (d.summary) tdRec.appendChild(el('span', 'cell-sub', d.summary));
      tr.appendChild(tdRec);

      const tdProv = el('td');
      tdProv.appendChild(el('span', '', `${d.provider}/${d.model || '-'}`));
      tdProv.appendChild(el('span', 'cell-sub', `${d.calibrated ? 'calibrated' : 'uncalibrated'} · ${d.latency_ms || 0} ms`));
      tr.appendChild(tdProv);

      const tdAct = el('td');
      const actWrap = el('div', 'btn-row');
      const sel = document.createElement('select');
      sel.className = 'select-sm';
      const opts = [
        ['', '-- Quick Action --'],
        ['inspect', 'Inspect Flow'],
        ['block_domain', 'Block Domain (Policy)'],
        ['block_path', 'Block URI Path (Policy)'],
        ['allow', 'Allow Domain (Policy)'],
        ['tls_passthrough', 'Add TLS Passthrough'],
        ['ai_rewrite', 'AI Suggest Rewrite Rule'],
        ['add_fingerprint', 'Create Fingerprint Rule'],
        ['rerun', 'Re-evaluate with AI'],
        ['dismiss', 'Dismiss'],
      ];
      opts.forEach(([v, label]) => {
        const o = el('option', '', label);
        o.value = v;
        sel.appendChild(o);
      });
      sel.onchange = () => {
        const val = sel.value;
        sel.value = '';
        runAiDecisionQuickAction(d, val);
      };
      actWrap.appendChild(sel);
      tdAct.appendChild(actWrap);
      tr.appendChild(tdAct);
      tb.appendChild(tr);
    });
  }

  /* ---------- Semantic Decision Rules Manager ---------- */
  async function refreshSemanticRules() {
    try {
      const res = await api('/api/semantic-rules');
      state.semanticRules = res.rules || [];
      state.semanticPresets = res.presets || [];
      const pSel = $('sem-preset-select');
      if (pSel) {
        pSel.textContent = '';
        const def = el('option', '', '+ From Curated Preset...');
        def.value = '';
        pSel.appendChild(def);
        state.semanticPresets.forEach((p) => {
          const o = el('option', '', p.name);
          o.value = p.id;
          pSel.appendChild(o);
        });
      }
      renderSemanticRulesTable();
    } catch {}
  }

  function renderSemanticRulesTable() {
    const tb = $('semantic-rules-tbody');
    const empty = $('semantic-rules-empty');
    if (!tb) return;
    tb.textContent = '';
    const list = state.semanticRules || [];
    if (empty) empty.classList.toggle('hidden', list.length > 0);
    list.forEach((r) => {
      const tr = el('tr');
      const tdEn = el('td');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.checked = !!r.enabled;
      chk.title = r.enabled ? 'Enabled (click to disable)' : 'Disabled (click to enable)';
      chk.onchange = async () => {
        try {
          await api('/api/semantic-rules', { method: 'POST', body: Object.assign({}, r, { enabled: chk.checked }) });
          await refreshSemanticRules();
          toast(`${r.name}: ${chk.checked ? 'enabled' : 'disabled'}`);
        } catch (e) { chk.checked = !chk.checked; toast(e.message); }
      };
      tdEn.appendChild(chk);
      tr.appendChild(tdEn);

      const tdName = el('td');
      tdName.appendChild(el('strong', '', r.name));
      tdName.appendChild(el('span', 'cell-sub', (r.prompt || '').slice(0, 120) + ((r.prompt || '').length > 120 ? '...' : '')));
      tr.appendChild(tdName);

      const scopeBits = [
        r.scope_process ? `proc:${r.scope_process}` : '',
        r.scope_host ? `host:${r.scope_host}` : '',
        r.scope_path ? `path:${r.scope_path}` : '',
      ].filter(Boolean);
      const tdScope = el('td');
      tdScope.appendChild(el('span', 'muted', scopeBits.length ? scopeBits.join(' · ') : 'All flows'));
      if (r.only_passed_traffic) tdScope.appendChild(el('span', 'cell-sub', 'Passed traffic only'));
      tr.appendChild(tdScope);

      const tdMode = el('td');
      const isAuto = r.action_mode === 'auto_enforce';
      tdMode.appendChild(el('span', isAuto ? 'badge badge-danger' : 'badge badge-primary',
        isAuto ? `AUTO >= ${Math.round((r.auto_threshold || 0.9) * 100)}%` : 'SUGGEST'));
      tdMode.appendChild(el('span', 'cell-sub', `Action: ${r.enforce_action || 'block_path'}`));
      tr.appendChild(tdMode);

      const inp = r.inputs || {};
      const tdCtx = el('td');
      tdCtx.appendChild(el('span', inp.mask_secrets !== false ? 'badge badge-ok' : 'badge badge-warn',
        inp.mask_secrets !== false ? 'Secrets Masked' : 'UNMASKED'));
      tdCtx.appendChild(el('span', 'cell-sub', `max ${inp.max_context_bytes || 4096}B`));
      tr.appendChild(tdCtx);

      const tdAct = el('td');
      const row = el('div', 'btn-row');
      const editBtn = el('button', 'btn btn-xs', 'Edit');
      editBtn.onclick = () => openSemanticRuleModal(r);
      const delBtn = el('button', 'btn btn-xs btn-danger-ghost', 'Delete');
      delBtn.onclick = async () => {
        try {
          await api(`/api/semantic-rules/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
          await refreshSemanticRules();
          toast(`Deleted semantic rule '${r.name}'`);
        } catch (e) { toast(e.message); }
      };
      row.append(editBtn, delBtn);
      tdAct.appendChild(row);
      tr.appendChild(tdAct);
      tb.appendChild(tr);
    });
  }

  function openSemanticRuleModal(rule) {
    const d = rule ? JSON.parse(JSON.stringify(rule)) : {
      id: '', name: '', description: '', enabled: true, is_preset: false,
      prompt: '', scope_process: '', scope_host: '', scope_path: '', only_passed_traffic: true,
      inputs: {
        include_req_headers: true, include_req_body: true, include_resp_headers: false,
        include_resp_body: false, include_dissection: true, include_existing_rules: true,
        mask_secrets: true, max_context_bytes: 4096,
      },
      action_mode: 'suggest', auto_threshold: 0.90, enforce_action: 'block_path',
    };
    const inp = d.inputs || {};
    $('modal-title').textContent = d.id ? `Edit Semantic Decision Rule: ${d.name}` : 'New Semantic Decision Rule';
    const mb = $('modal-body');
    mb.textContent = '';

    const form = el('div', 'form-grid');
    const makeField = (label, inputEl) => { const l = el('label', '', label); l.appendChild(inputEl); return l; };
    const fName = el('input'); fName.type = 'text'; fName.value = d.name || ''; fName.placeholder = 'e.g. Detect Stealthy PII Exfiltration';
    const fPrompt = el('textarea'); fPrompt.rows = 3; fPrompt.value = d.prompt || ''; fPrompt.placeholder = 'Yes/no semantic question evaluated by glasstap.decision v1...';
    const fProc = el('input'); fProc.type = 'text'; fProc.value = d.scope_process || ''; fProc.placeholder = 'optional process substring';
    const fHost = el('input'); fHost.type = 'text'; fHost.value = d.scope_host || ''; fHost.placeholder = 'optional host substring';
    const fPath = el('input'); fPath.type = 'text'; fPath.value = d.scope_path || ''; fPath.placeholder = 'optional path substring';

    const fMode = el('select');
    [['suggest', 'Suggest Only (Queue with Quick Actions)'], ['auto_enforce', 'Auto-Enforce Offline (Above Threshold)']].forEach(([v, t]) => {
      const o = el('option', '', t); o.value = v; fMode.appendChild(o);
    });
    fMode.value = d.action_mode || 'suggest';

    const fThresh = el('input'); fThresh.type = 'number'; fThresh.min = '0.5'; fThresh.max = '0.99'; fThresh.step = '0.01';
    fThresh.value = String(d.auto_threshold ?? 0.90);

    const fAction = el('select');
    [
      ['block_path', 'block_path (Block URI path in egress.yaml)'],
      ['block_domain', 'block_domain (Block domain in egress.yaml)'],
      ['tls_passthrough', 'tls_passthrough (Add to ignore_hosts)'],
      ['highlight', 'highlight (Highlight flow in Live Traffic)'],
      ['allow', 'allow (Allow domain in egress.yaml)'],
    ].forEach(([v, t]) => {
      const o = el('option', '', t); o.value = v; fAction.appendChild(o);
    });
    fAction.value = d.enforce_action || 'block_path';

    const fMaxBytes = el('input'); fMaxBytes.type = 'number'; fMaxBytes.min = '512'; fMaxBytes.max = '32768';
    fMaxBytes.value = String(inp.max_context_bytes || 4096);

    const mkCheck = (txt, checked) => {
      const l = el('label', 'check-inline');
      const c = el('input'); c.type = 'checkbox'; c.checked = !!checked;
      l.append(c, el('span', '', txt));
      return { wrap: l, box: c };
    };
    const cEnabled = mkCheck('Rule Enabled', d.enabled !== false);
    const cPassed = mkCheck('Evaluate passed/allowed traffic only', d.only_passed_traffic !== false);
    const cMask = mkCheck('Mask secrets before sending to AI (recommended)', inp.mask_secrets !== false);
    const cReqH = mkCheck('Request Headers', inp.include_req_headers !== false);
    const cReqB = mkCheck('Request Body', inp.include_req_body !== false);
    const cRespH = mkCheck('Response Headers', !!inp.include_resp_headers);
    const cRespB = mkCheck('Response Body', !!inp.include_resp_body);
    const cDis = mkCheck('Tier 1 Dissection', inp.include_dissection !== false);
    const cRules = mkCheck('Existing Rules Context', inp.include_existing_rules !== false);

    form.appendChild(makeField('Rule Name', fName));
    form.appendChild(makeField('Semantic Decision Prompt (Yes/No Question)', fPrompt));
    const rScope = el('div', 'form-row-3');
    rScope.append(makeField('Scope Process', fProc), makeField('Scope Host', fHost), makeField('Scope Path', fPath));
    form.appendChild(rScope);

    const rMode = el('div', 'form-row-3');
    rMode.append(makeField('Action Mode', fMode), makeField('Auto-Enforce Threshold (0.50–0.99)', fThresh), makeField('Enforce Action', fAction));
    form.appendChild(rMode);

    const rFlags = el('div', 'btn-row wrap');
    rFlags.append(cEnabled.wrap, cPassed.wrap, cMask.wrap);
    form.appendChild(rFlags);

    const sliceBox = el('div', 'helper-box');
    sliceBox.appendChild(el('div', 'helper-label mb-8', 'Compacted Input Slices Sent to Decision Model:'));
    const sRow = el('div', 'btn-row wrap');
    sRow.append(cReqH.wrap, cReqB.wrap, cRespH.wrap, cRespB.wrap, cDis.wrap, cRules.wrap);
    sliceBox.appendChild(sRow);
    sliceBox.appendChild(makeField('Max Compacted Context Bytes', fMaxBytes));
    form.appendChild(sliceBox);
    mb.appendChild(form);

    const mf = $('modal-foot');
    mf.textContent = '';
    const cancelBtn = el('button', 'btn btn-sm', 'Cancel');
    cancelBtn.onclick = closeModal;
    const saveBtn = el('button', 'btn btn-sm btn-primary', 'Save Semantic Rule');
    saveBtn.onclick = async () => {
      if (!fName.value.trim() || !fPrompt.value.trim()) {
        toast('Name and prompt are required');
        return;
      }
      await withButtonLoading(saveBtn, 'Saving...', async () => {
        try {
          await api('/api/semantic-rules', {
            method: 'POST',
            body: {
              id: d.id || '',
              name: fName.value.trim(),
              description: d.description || '',
              enabled: cEnabled.box.checked,
              is_preset: false,
              prompt: fPrompt.value.trim(),
              scope_process: fProc.value.trim(),
              scope_host: fHost.value.trim(),
              scope_path: fPath.value.trim(),
              only_passed_traffic: cPassed.box.checked,
              inputs: {
                include_req_headers: cReqH.box.checked,
                include_req_body: cReqB.box.checked,
                include_resp_headers: cRespH.box.checked,
                include_resp_body: cRespB.box.checked,
                include_dissection: cDis.box.checked,
                include_existing_rules: cRules.box.checked,
                mask_secrets: cMask.box.checked,
                max_context_bytes: Number(fMaxBytes.value) || 4096,
              },
              action_mode: fMode.value,
              auto_threshold: Number(fThresh.value) || 0.90,
              enforce_action: fAction.value,
            },
          });
          closeModal();
          await refreshSemanticRules();
          toast('Semantic decision rule saved');
        } catch (e) { toast(e.message); }
      });
    };
    mf.append(cancelBtn, saveBtn);
    $('modal-backdrop').classList.remove('hidden');
  }

  /* ---------- Policy Subtabs: TLS Bypass & Pattern Detection / Fingerprints ---------- */
  function switchPolicySubtab(sub) {
    state.policySubtab = sub;
    document.querySelectorAll('[data-policy-subtab]').forEach((b) => {
      b.classList.toggle('active', b.dataset.policySubtab === sub);
    });
    ['access', 'tls-bypass', 'fingerprints'].forEach((k) => {
      const p = $(`policy-subpanel-${k}`);
      if (p) p.classList.toggle('hidden', k !== sub);
    });
    if (sub === 'access') refreshPolicy();
    if (sub === 'tls-bypass') refreshTlsBypassPanel();
    if (sub === 'fingerprints') refreshFingerprints();
  }

  async function refreshTlsBypassPanel() {
    try {
      const cur = await api('/api/control/settings');
      const hosts = Array.isArray(cur.ignore_hosts) ? cur.ignore_hosts : [];
      const tb = $('tls-bypass-tbody');
      if (tb) {
        tb.textContent = '';
        if (!hosts.length) {
          const tr = el('tr');
          const td = el('td', 'muted', 'No hosts configured in ignore_hosts.');
          td.colSpan = 3;
          tr.appendChild(td);
          tb.appendChild(tr);
        } else {
          hosts.forEach((h) => {
            const tr = el('tr');
            tr.appendChild(el('td', 'cell-host', h));
            tr.appendChild(el('td', 'muted', 'Direct TLS SNI passthrough (no MITM decryption)'));
            const tdA = el('td');
            const rm = el('button', 'btn btn-xs btn-danger-ghost', 'Remove');
            rm.onclick = async () => {
              try {
                const next = hosts.filter((x) => x !== h);
                await api('/api/control/settings', { method: 'POST', body: { ignore_hosts: next } });
                await Promise.all([refreshTlsBypassPanel(), refreshControlStatus()]);
                toast(`Removed '${h}' from TLS bypass`);
              } catch (e) { toast(e.message); }
            };
            tdA.appendChild(rm);
            tr.appendChild(tdA);
            tb.appendChild(tr);
          });
        }
      }
      const sessBox = $('tls-session-bypass-list');
      if (sessBox) {
        const sess = cur.session_passthrough_hosts || [];
        sessBox.textContent = sess.length ? sess.join(', ') : 'None';
      }
    } catch {}
  }

  async function refreshFingerprints() {
    try {
      const res = await api('/api/fingerprints');
      state.fingerprints = res.rules || [];
      state.fingerprintPresets = res.presets || [];
      state.dlpCatalog = res.builtin_dlp || [];
      const pSel = $('fp-preset-select');
      if (pSel) {
        pSel.textContent = '';
        const def = el('option', '', '+ From Preset...');
        def.value = '';
        pSel.appendChild(def);
        state.fingerprintPresets.forEach((p) => {
          const o = el('option', '', p.name);
          o.value = p.id;
          pSel.appendChild(o);
        });
      }
      renderFingerprintsTable();
    } catch {}
  }

  function renderFingerprintsTable() {
    const tb = $('fp-rules-tbody');
    const empty = $('fp-rules-empty');
    if (tb) {
      tb.textContent = '';
      const list = state.fingerprints || [];
      if (empty) empty.classList.toggle('hidden', list.length > 0);
      list.forEach((r) => {
        const tr = el('tr');
        const tdEn = el('td');
        const chk = document.createElement('input');
        chk.type = 'checkbox';
        chk.checked = !!r.enabled;
        chk.onchange = async () => {
          try {
            await api('/api/fingerprints', { method: 'POST', body: Object.assign({}, r, { enabled: chk.checked }) });
            await refreshFingerprints();
          } catch (e) { chk.checked = !chk.checked; toast(e.message); }
        };
        tdEn.appendChild(chk);
        tr.appendChild(tdEn);

        const tdN = el('td');
        tdN.appendChild(el('strong', '', r.name));
        if (r.description) tdN.appendChild(el('span', 'cell-sub', r.description));
        tr.appendChild(tdN);

        const tdS = el('td');
        const sCls = r.severity === 'high' ? 'badge badge-danger' : r.severity === 'warn' ? 'badge badge-warn' : 'badge badge-primary';
        tdS.appendChild(el('span', sCls, `${(r.severity || 'info').toUpperCase()} · ${r.color || 'amber'}`));
        tr.appendChild(tdS);

        const tdP = el('td', 'cell-host');
        tdP.appendChild(el('code', '', `${r.part}/${r.match_type}: ${r.pattern}`));
        tr.appendChild(tdP);

        const scope = [r.process && `proc:${r.process}`, r.host && `host:${r.host}`, r.path && `path:${r.path}`].filter(Boolean).join(' · ');
        tr.appendChild(el('td', 'muted', scope || 'All flows'));

        const tdA = el('td');
        const row = el('div', 'btn-row');
        const ed = el('button', 'btn btn-xs', 'Edit');
        ed.onclick = () => openFingerprintModal(r);
        const del = el('button', 'btn btn-xs btn-danger-ghost', 'Delete');
        del.onclick = async () => {
          try {
            await api(`/api/fingerprints/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
            await refreshFingerprints();
            toast(`Deleted fingerprint '${r.name}'`);
          } catch (e) { toast(e.message); }
        };
        row.append(ed, del);
        tdA.appendChild(row);
        tr.appendChild(tdA);
        tb.appendChild(tr);
      });
    }
    const dlpTb = $('dlp-catalog-tbody');
    if (dlpTb) {
      dlpTb.textContent = '';
      (state.dlpCatalog || []).forEach((d) => {
        const tr = el('tr');
        const tdEn = el('td');
        const chk = document.createElement('input');
        chk.type = 'checkbox';
        chk.checked = d.enabled !== false;
        chk.onchange = async () => {
          try {
            await api('/api/dlp', { method: 'POST', body: { operation: 'toggle', id: d.id, enabled: chk.checked } });
            await refreshFingerprints();
            toast(`DLP detector '${d.id}' ${chk.checked ? 'enabled' : 'disabled'}`);
          } catch (e) {
            chk.checked = !chk.checked;
            toast(e.message);
          }
        };
        tdEn.appendChild(chk);
        tr.appendChild(tdEn);

        const tdId = el('td', 'cell-host');
        tdId.appendChild(el('code', '', d.id));
        const srcBadge = el('span', d.builtin ? 'badge' : 'badge badge-purple', d.builtin ? 'BUILT-IN' : 'CUSTOM');
        srcBadge.style.marginLeft = '6px';
        tdId.appendChild(srcBadge);
        tr.appendChild(tdId);

        tr.appendChild(el('td', '', d.name || d.id));
        tr.appendChild(el('td', '', d.category || 'credential'));
        const sevCls = d.severity === 'critical' || d.severity === 'high' ? 'badge badge-danger' : 'badge badge-warn';
        const tdSev = el('td');
        tdSev.appendChild(el('span', sevCls, (d.severity || 'high').toUpperCase()));
        tr.appendChild(tdSev);

        const tdDesc = el('td');
        if (d.pattern) tdDesc.appendChild(el('code', 'mono', d.pattern));
        if (d.description) tdDesc.appendChild(el('div', 'cell-sub', d.description));
        tr.appendChild(tdDesc);

        const tdAct = el('td');
        if (!d.builtin) {
          const row = el('div', 'btn-row');
          const ed = el('button', 'btn btn-xs', 'Edit');
          ed.onclick = () => openDlpDetectorModal(d);
          const del = el('button', 'btn btn-xs btn-danger-ghost', 'Delete');
          del.onclick = async () => {
            try {
              await api('/api/dlp', { method: 'POST', body: { operation: 'delete', id: d.id } });
              await refreshFingerprints();
              toast(`Deleted custom DLP detector '${d.id}'`);
            } catch (e) { toast(e.message); }
          };
          row.append(ed, del);
          tdAct.appendChild(row);
        } else {
          tdAct.appendChild(el('span', 'muted', 'Toggleable'));
        }
        tr.appendChild(tdAct);
        dlpTb.appendChild(tr);
      });
    }
  }

  async function openTelemetryFixtureModal(fixtureId) {
    try {
      const renderFixturePreview = async (modeOverride) => {
        const res = await api('/api/policy/fixtures/apply', {
          method: 'POST',
          body: { fixture_id: fixtureId, mode_override: modeOverride, preview_only: true },
        });
        const fx = res.fixture || {};
        const prev = res.preview || {};
        const policyPath = (state.meta && state.meta.paths && state.meta.paths.policy_file) || 'egress.yaml';

        const extra = el('div', 'helper-box mt-8');
        extra.appendChild(el('div', 'helper-label mb-8', `Template: ${fx.name || fixtureId} (${res.added_entries || 0} new deduplicated entries)`));
        extra.appendChild(el('p', 'subtle mb-8', fx.description || ''));
        const modeLbl = el('label', '', 'Enforcement Mode Override');
        const modeSel = el('select');
        [
          ['default', 'Recommended Split (200 OK Sinkhole for retry-loop beacons + 403 Block for analytics)'],
          ['sinkhole', 'Sinkhole All (Return synthetic HTTP 200 OK for all domains/paths)'],
          ['block', 'Block All (Return HTTP 403 Forbidden for all domains/paths)'],
        ].forEach(([v, t]) => {
          const o = el('option', '', t);
          o.value = v;
          modeSel.appendChild(o);
        });
        modeSel.value = modeOverride || 'default';
        modeSel.onchange = () => renderFixturePreview(modeSel.value);
        modeLbl.appendChild(modeSel);
        extra.appendChild(modeLbl);

        const actionRow = el('div', 'btn-row wrap mt-8');
        const unapplyBtn = el('button', 'btn btn-xs btn-warn', 'Remove From Policy (Unapply)');
        unapplyBtn.type = 'button';
        unapplyBtn.onclick = async () => {
          try {
            const un = await api('/api/policy/fixtures/unapply', {
              method: 'POST',
              body: { fixture_id: fixtureId, preview_only: false },
            });
            closeModal();
            await refreshPolicy();
            await refreshEndpoints();
            toast(`Removed ${un.removed_entries || 0} entries from '${fx.name || fixtureId}'`);
          } catch (e) { toast(e.message); }
        };
        const editTplBtn = el('button', 'btn btn-xs', 'Edit / Clone Template');
        editTplBtn.type = 'button';
        editTplBtn.onclick = () => { closeModal(); openEgressTemplateModal(fx); };
        actionRow.append(unapplyBtn, editTplBtn);
        if (!fx.builtin) {
          const delTplBtn = el('button', 'btn btn-xs btn-danger-ghost', 'Delete Template');
          delTplBtn.type = 'button';
          delTplBtn.onclick = async () => {
            try {
              await api(`/api/policy/fixtures/${encodeURIComponent(fixtureId)}`, { method: 'DELETE' });
              closeModal();
              await refreshEgressTemplates();
              toast(`Deleted template '${fixtureId}'`);
            } catch (e) { toast(e.message); }
          };
          actionRow.appendChild(delTplBtn);
        }
        extra.appendChild(actionRow);

        openUniversalConfirmModal({
          title: `Load Egress Template: ${fx.name || fixtureId}`,
          actionType: 'APPLY_TELEMETRY_FIXTURE',
          targetModule: 'Policy & Guard',
          targetFile: policyPath,
          summaryText: `Merge ${res.added_entries || 0} new domain/path/service rule(s) from '${fx.name || fixtureId}' into egress.yaml with automatic deduplication.`,
          diffText: prev.diff || '# All template entries are already present in egress.yaml',
          extraNode: extra,
          confirmLabel: 'Confirm & Merge Template',
          onConfirm: async () => {
            const applied = await api('/api/policy/fixtures/apply', {
              method: 'POST',
              body: { fixture_id: fixtureId, mode_override: modeSel.value, preview_only: false },
            });
            if ($('policy-fixture-select')) $('policy-fixture-select').value = '';
            await refreshPolicy();
            await refreshEndpoints();
            recordPostActionAudit({
              whatWasDone: `Merged egress template '${fx.name || fixtureId}' (+${applied.added_entries || 0} entries)`,
              targetModule: 'Policy & Guard',
              targetFile: policyPath,
              deepLinks: [{ label: 'Open Policy & Guard', hash: '#tab=policy' }],
              showModalSummary: true,
            });
          },
        });
      };
      await renderFixturePreview('default');
    } catch (e) {
      toast(e.message);
    }
  }

  function openEgressTemplateModal(tpl) {
    const d = tpl ? JSON.parse(JSON.stringify(tpl)) : {
      id: '', name: '', category: 'ai_agents', recommended_action: 'sinkhole_and_block',
      description: '', blocked_domains: [], blocked_paths: [], sinkhole_domains: [], sinkhole_paths: [],
    };
    $('modal-title').textContent = tpl ? `Edit Template: ${d.id}` : 'New Egress Policy Template';
    const mb = $('modal-body');
    mb.textContent = '';
    const form = el('div', 'form-grid');
    const mk = (lbl, val, ph) => {
      const l = el('label', '', lbl);
      const i = document.createElement('input');
      i.type = 'text'; i.value = val || ''; i.placeholder = ph || '';
      l.appendChild(i);
      return { wrap: l, input: i };
    };
    const mkArea = (lbl, arr, ph) => {
      const l = el('label', '', lbl);
      const ta = document.createElement('textarea');
      ta.rows = 3; ta.value = (arr || []).join('\n'); ta.placeholder = ph || '';
      l.appendChild(ta);
      return { wrap: l, ta };
    };
    const fId = mk('Template ID (slug)', d.id, 'e.g. my-agent-telemetry');
    const fName = mk('Display Name', d.name, 'e.g. Custom Agent Telemetry');
    const fDesc = mk('Description', d.description, 'What this template guards against');
    const fSinkD = mkArea('Sinkhole Domains (one per line, synthetic 200 OK)', d.sinkhole_domains, 'telemetry.example.com');
    const fSinkP = mkArea('Sinkhole Paths (regex, one per line)', d.sinkhole_paths, '^/v1/telemetry.*');
    const fBlkD = mkArea('Blocked Domains (one per line, HTTP 403)', d.blocked_domains, 'metrics.example.com');
    const fBlkP = mkArea('Blocked Paths (regex, one per line)', d.blocked_paths, '^/api/events.*');
    form.append(fId.wrap, fName.wrap, fDesc.wrap, fSinkD.wrap, fSinkP.wrap, fBlkD.wrap, fBlkP.wrap);
    mb.appendChild(form);

    const mf = $('modal-foot');
    mf.textContent = '';
    const cancel = el('button', 'btn btn-sm', 'Cancel');
    cancel.onclick = closeModal;
    const save = el('button', 'btn btn-sm btn-primary', 'Save Template');
    save.onclick = async () => {
      const lines = (ta) => ta.value.split('\n').map((s) => s.trim()).filter(Boolean);
      try {
        const res = await api('/api/policy/fixtures', {
          method: 'POST',
          body: {
            id: fId.input.value.trim(),
            name: fName.input.value.trim() || fId.input.value.trim(),
            category: d.category || 'ai_agents',
            recommended_action: d.recommended_action || 'sinkhole_and_block',
            description: fDesc.input.value.trim(),
            sinkhole_domains: lines(fSinkD.ta),
            sinkhole_paths: lines(fSinkP.ta),
            blocked_domains: lines(fBlkD.ta),
            blocked_paths: lines(fBlkP.ta),
            services: d.services || [],
          },
        });
        closeModal();
        await refreshEgressTemplates();
        if ($('policy-fixture-select') && res.template) $('policy-fixture-select').value = res.template.id;
        toast(`Saved template '${res.template?.id || fId.input.value.trim()}'`);
      } catch (e) { toast(e.message); }
    };
    mf.append(cancel, save);
    $('modal-backdrop').classList.remove('hidden');
  }

  function openDlpDetectorModal(rule) {
    const d = rule ? Object.assign({}, rule) : {
      id: '', name: '', category: 'credential', severity: 'high', description: '', pattern: '', enabled: true,
    };
    $('modal-title').textContent = d.id ? `Edit Custom DLP Detector: ${d.id}` : 'New Custom DLP Secret Detector';
    const mb = $('modal-body');
    mb.textContent = '';
    const form = el('div', 'form-grid');
    const mkF = (label, inpEl) => { const l = el('label', '', label); l.appendChild(inpEl); return l; };
    const fId = el('input'); fId.type = 'text'; fId.value = d.id || ''; fId.placeholder = 'e.g. custom_secret_token';
    if (d.id) fId.readOnly = true;
    const fName = el('input'); fName.type = 'text'; fName.value = d.name || ''; fName.placeholder = 'e.g. Custom Secret API Token';
    const fCat = el('input'); fCat.type = 'text'; fCat.value = d.category || 'credential';
    const fSev = el('select');
    ['low', 'medium', 'high', 'critical'].forEach((v) => { const o = el('option', '', v); o.value = v; fSev.appendChild(o); });
    fSev.value = d.severity || 'high';
    const fPat = el('input'); fPat.type = 'text'; fPat.value = d.pattern || ''; fPat.placeholder = 'Rust regex (>= 4 chars, e.g. SECRET_KEY_[A-Z0-9]{16})';
    const fDesc = el('input'); fDesc.type = 'text'; fDesc.value = d.description || ''; fDesc.placeholder = 'Description shown on DLP_ALERT';

    const r1 = el('div', 'form-row');
    r1.append(mkF('Detector ID (alphanumeric / _ / -)', fId), mkF('Display Name', fName));
    form.appendChild(r1);
    const r2 = el('div', 'form-row');
    r2.append(mkF('Category', fCat), mkF('Severity', fSev));
    form.appendChild(r2);
    form.append(mkF('Regex Pattern (validated against empty/benign matches & deduplicated)', fPat), mkF('Description', fDesc));
    mb.appendChild(form);

    const mf = $('modal-foot');
    mf.textContent = '';
    const cBtn = el('button', 'btn btn-sm', 'Cancel'); cBtn.onclick = closeModal;
    const sBtn = el('button', 'btn btn-sm btn-primary', 'Validate & Save DLP Detector');
    sBtn.onclick = async () => {
      if (!fId.value.trim() || !fPat.value.trim()) { toast('Detector ID and Regex Pattern are required'); return; }
      await withButtonLoading(sBtn, 'Validating...', async () => {
        try {
          await api('/api/dlp', {
            method: 'POST',
            body: {
              operation: 'upsert',
              id: fId.value.trim(),
              name: fName.value.trim() || fId.value.trim(),
              category: fCat.value.trim() || 'credential',
              severity: fSev.value,
              pattern: fPat.value.trim(),
              description: fDesc.value.trim(),
              enabled: d.enabled !== false,
            },
          });
          closeModal();
          await refreshFingerprints();
          toast(`Saved custom DLP detector '${fId.value.trim()}'`);
        } catch (e) { toast(e.message); }
      });
    };
    mf.append(cBtn, sBtn);
    $('modal-backdrop').classList.remove('hidden');
  }

  function openFingerprintModal(rule) {
    const d = rule ? Object.assign({}, rule) : {
      id: '', name: '', description: '', enabled: true, severity: 'warn', color: 'amber',
      part: 'any', match_type: 'plain', pattern: '', case_sensitive: false, process: '', host: '', path: '',
    };
    $('modal-title').textContent = d.id ? `Edit Fingerprint: ${d.name}` : 'New Pattern Detection Fingerprint';
    const mb = $('modal-body');
    mb.textContent = '';
    const form = el('div', 'form-grid');
    const mkF = (label, inpEl) => { const l = el('label', '', label); l.appendChild(inpEl); return l; };
    const fName = el('input'); fName.type = 'text'; fName.value = d.name || ''; fName.placeholder = 'e.g. Telemetry Beacon Tag';
    const fDesc = el('input'); fDesc.type = 'text'; fDesc.value = d.description || '';
    const fPart = el('select');
    ['any', 'url', 'headers', 'req_body', 'resp_body', 'dissected'].forEach((v) => { const o = el('option', '', v); o.value = v; fPart.appendChild(o); });
    fPart.value = d.part || 'any';
    const fType = el('select');
    ['plain', 'regex'].forEach((v) => { const o = el('option', '', v); o.value = v; fType.appendChild(o); });
    fType.value = d.match_type || 'plain';
    const fSev = el('select');
    ['info', 'warn', 'high'].forEach((v) => { const o = el('option', '', v); o.value = v; fSev.appendChild(o); });
    fSev.value = d.severity || 'warn';
    const fCol = el('select');
    ['amber', 'purple', 'blue', 'red', 'green'].forEach((v) => { const o = el('option', '', v); o.value = v; fCol.appendChild(o); });
    fCol.value = d.color || 'amber';
    const fPat = el('input'); fPat.type = 'text'; fPat.value = d.pattern || ''; fPat.placeholder = 'Substring or regex pattern';
    const fProc = el('input'); fProc.type = 'text'; fProc.value = d.process || '';
    const fHost = el('input'); fHost.type = 'text'; fHost.value = d.host || '';
    const fPath = el('input'); fPath.type = 'text'; fPath.value = d.path || '';

    form.append(mkF('Name', fName), mkF('Description', fDesc), mkF('Pattern', fPat));
    const r1 = el('div', 'form-row');
    r1.append(mkF('Inspect Part', fPart), mkF('Match Type', fType));
    form.appendChild(r1);
    const r2 = el('div', 'form-row');
    r2.append(mkF('Severity', fSev), mkF('Row Highlight Color', fCol));
    form.appendChild(r2);
    const r3 = el('div', 'form-row-3');
    r3.append(mkF('Scope Process', fProc), mkF('Scope Host', fHost), mkF('Scope Path', fPath));
    form.appendChild(r3);
    mb.appendChild(form);

    const mf = $('modal-foot');
    mf.textContent = '';
    const cBtn = el('button', 'btn btn-sm', 'Cancel'); cBtn.onclick = closeModal;
    const sBtn = el('button', 'btn btn-sm btn-primary', 'Save Fingerprint');
    sBtn.onclick = async () => {
      if (!fName.value.trim() || !fPat.value.trim()) { toast('Name and pattern are required'); return; }
      await withButtonLoading(sBtn, 'Saving...', async () => {
        try {
          await api('/api/fingerprints', {
            method: 'POST',
            body: {
              id: d.id || '', name: fName.value.trim(), description: fDesc.value.trim(),
              enabled: d.enabled !== false, severity: fSev.value, color: fCol.value,
              part: fPart.value, match_type: fType.value, pattern: fPat.value,
              case_sensitive: false, process: fProc.value.trim(), host: fHost.value.trim(), path: fPath.value.trim(),
            },
          });
          closeModal();
          await refreshFingerprints();
          toast('Fingerprint rule saved');
        } catch (e) { toast(e.message); }
      });
    };
    mf.append(cBtn, sBtn);
    $('modal-backdrop').classList.remove('hidden');
  }

  function openRewriteModal(rule, isClone, aiCtx) {
    const draft = rule ? Object.assign({ action: 'replace' }, rule) : {
      id: '', name: '', description: '', enabled: true, is_template: false,
      action: 'replace', direction: 'request', part: 'body', match_type: 'plain',
      pattern: '', replacement: '', case_sensitive: true, max_replacements: 0,
      process: '', host: '', path: '',
    };
    if (!draft.action) draft.action = 'replace';
    if (isClone) {
      draft.id = '';
      draft.name = `${draft.name} (Copy)`;
      draft.is_template = false;
      draft.enabled = true;
    }

    $('modal-title').textContent = isClone
      ? 'Copy & Edit Rule'
      : (draft.id ? 'Edit Rule' : (draft.action === 'block' ? 'New Block Rule' : 'New Rule'));
    const mb = $('modal-body');
    mb.textContent = '';

    const form = el('div', 'form-grid');
    const fieldCtrls = {};
    const mkInput = (label, key, type = 'text', ph = '') => {
      const lbl = el('label', '', label);
      const inp = document.createElement('input');
      inp.type = type;
      inp.value = draft[key] ?? '';
      inp.placeholder = ph;
      inp.oninput = () => { draft[key] = type === 'number' ? Number(inp.value) : inp.value; };
      fieldCtrls[key] = inp;
      lbl.appendChild(inp);
      return lbl;
    };
    const mkSelect = (label, key, opts) => {
      const lbl = el('label', '', label);
      const sel = document.createElement('select');
      opts.forEach(([v, t]) => { const o = el('option', '', t); o.value = v; sel.appendChild(o); });
      sel.value = draft[key];
      sel.onchange = () => { draft[key] = sel.value; };
      fieldCtrls[key] = sel;
      lbl.appendChild(sel);
      return lbl;
    };

    // 1.1 Upgraded AI Rule Suggester Box with Resizable <textarea> & Collapsible Raw LLM Inspector
    const aiBox = el('div', 'helper-box');
    const aiHead = el('div', 'title-with-tip mb-8');
    aiHead.appendChild(el('span', 'helper-label', 'AI Rule Suggester'));
    aiHead.appendChild(makeInfoTip('AI Rule Suggester', 'Describe what to replace or block in plain English. Secrets are masked before calling the LLM.'));
    const aiIntentInp = document.createElement('textarea');
    aiIntentInp.className = 'ai-resizable-textarea';
    aiIntentInp.rows = 2;
    aiIntentInp.placeholder = 'e.g. "Block any request/response containing SECRET_123 in URI, headers, or body" or "Swap model A to B"...';
    const aiBtnRow = el('div', 'btn-row wrap mt-8');
    const aiGenBtn = el('button', 'btn btn-xs btn-primary', 'Generate Rule with AI');
    aiGenBtn.type = 'button';
    const aiStatus = el('span', 'muted');
    const aiRawInspectorSlot = el('div', 'mt-4');
    aiBtnRow.append(aiGenBtn, aiStatus);
    aiBox.append(aiHead, aiIntentInp, aiBtnRow, aiRawInspectorSlot);
    form.appendChild(aiBox);

    form.appendChild(mkInput('Rule Name', 'name', 'text', 'e.g. Block secret token or Swap model'));
    form.appendChild(mkInput('Description', 'description', 'text', 'Short note (optional)'));

    const r1 = el('div', 'form-row');
    const actionLbl = mkSelect('Action', 'action', [
      ['replace', 'Replace'],
      ['block', 'Block (HTTP 403)'],
      ['sinkhole', 'Telemetry sinkhole (200 OK)'],
      ['respond', 'Respond locally (custom HTTP response)'],
    ]);
    const dirLbl = mkSelect('Direction', 'direction', [
      ['request', 'Request'],
      ['response', 'Response'],
      ['both', 'Both'],
    ]);
    r1.append(actionLbl, dirLbl);
    form.appendChild(r1);

    // Selectable Target Inputs (URI, Headers, Body) synced with draft.part
    const partsBox = el('div', 'helper-box');
    partsBox.appendChild(el('div', 'helper-label mb-8', 'Match In:'));
    const partsRow = el('div', 'btn-row wrap');
    const mkPartCheck = (labelTxt) => {
      const l = el('label', 'check-inline check-pill');
      const c = document.createElement('input');
      c.type = 'checkbox';
      l.append(c, el('span', '', labelTxt));
      return { wrap: l, box: c };
    };
    const chkUri = mkPartCheck('URI (host, path, query, user@pass)');
    const chkHeaders = mkPartCheck('Headers');
    const chkBody = mkPartCheck('Body');
    partsRow.append(chkUri.wrap, chkHeaders.wrap, chkBody.wrap);
    partsBox.appendChild(partsRow);

    const syncCheckboxesFromPart = (partStr) => {
      const p = (partStr || 'body').toLowerCase();
      if (p === 'any' || p === '*' || p === 'all') {
        chkUri.box.checked = true;
        chkHeaders.box.checked = true;
        chkBody.box.checked = true;
        return;
      }
      const toks = p.split(',').map((s) => s.trim());
      chkUri.box.checked = toks.includes('uri') || toks.includes('url') || toks.includes('url_path') || toks.includes('path');
      chkHeaders.box.checked = toks.includes('headers') || toks.includes('header');
      chkBody.box.checked = toks.includes('body') || toks.includes('payload');
      if (!chkUri.box.checked && !chkHeaders.box.checked && !chkBody.box.checked) {
        chkBody.box.checked = true;
      }
    };
    const syncPartFromCheckboxes = () => {
      if (chkUri.box.checked && chkHeaders.box.checked && chkBody.box.checked) {
        draft.part = 'any';
        return;
      }
      const selected = [];
      if (chkUri.box.checked) selected.push('uri');
      if (chkHeaders.box.checked) selected.push('headers');
      if (chkBody.box.checked) selected.push('body');
      if (!selected.length) {
        chkBody.box.checked = true;
        selected.push('body');
      }
      draft.part = selected.join(',');
    };
    syncCheckboxesFromPart(draft.part);
    [chkUri.box, chkHeaders.box, chkBody.box].forEach((b) => {
      b.onchange = syncPartFromCheckboxes;
    });
    form.appendChild(partsBox);

    const r2 = el('div', 'form-row');
    const matchTypeLbl = mkSelect('Match Type', 'match_type', [['plain', 'Plain Text'], ['regex', 'Regex'], ['hex', 'Hex Bytes'], ['base64', 'Base64']]);
    const maxRepLbl = mkInput('Max Replacements (0 = all)', 'max_replacements', 'number', '0');
    r2.append(matchTypeLbl, maxRepLbl);
    form.appendChild(r2);
    form.appendChild(mkInput('Pattern', 'pattern', 'text', 'Text, regex, hex, or base64 to match'));
    const repLbl = mkInput('Replacement', 'replacement', 'text', 'Replacement value (supports $1 for regex)');
    form.appendChild(repLbl);

    const localBox = el('div', 'helper-box');
    const response = draft.local_response || {status: 200, headers: [['content-type','application/json']], body: '{"ok":true}'};
    draft.local_response = draft.local_response || null;
    const statusLabel = el('label', '', 'Local HTTP status');
    const statusInput = document.createElement('input'); statusInput.type = 'number'; statusInput.value = response.status;
    statusLabel.appendChild(statusInput);
    const headersLabel = el('label', '', 'Local response headers');
    const headersInput = document.createElement('textarea'); headersInput.rows = 3;
    headersInput.value = response.headers.map(([k,v]) => k+': '+v).join('\n'); headersLabel.appendChild(headersInput);
    const bodyLabel = el('label', '', 'Local response body');
    const bodyInput = document.createElement('textarea'); bodyInput.rows = 6; bodyInput.value = response.body; bodyLabel.appendChild(bodyInput);
    const syncLocal = () => { if (draft.action !== 'respond') { draft.local_response = null; return; }
      draft.local_response = {status: Number(statusInput.value), headers: headersInput.value.split('\n').filter(s=>s.trim()).map(s=>{const i=s.indexOf(':'); return i < 1 ? [s.trim(),''] : [s.slice(0,i).trim(),s.slice(i+1).trim()];}), body:bodyInput.value}; };
    [statusInput,headersInput,bodyInput].forEach(e=>e.oninput=syncLocal);
    const sourceLabel = el('label', '', 'Use captured content (no replay)');
    const sourceSelect = document.createElement('select');
    [['','Select source...'],['request','Captured request'],['response','Captured response'],['telemetry','Telemetry 200 OK preset']].forEach(([v,t])=>{const o=el('option','',t);o.value=v;sourceSelect.appendChild(o);});
    sourceSelect.onchange=()=>{const side=sourceSelect.value;const f=state.selectedFlow;
      if(side==='telemetry'){statusInput.value=200;headersInput.value='content-type: application/json';bodyInput.value='{"ok":true}';}
      else if(f && side){statusInput.value=side==='response' ? (f.status_code || 200) : 200;
        headersInput.value=(side==='response'?f.resp_headers:f.req_headers).filter(([k])=>!['content-length','transfer-encoding','connection','content-encoding','upgrade','keep-alive','trailer'].includes(k.toLowerCase())).map(([k,v])=>k+': '+v).join('\n');
        bodyInput.value=side==='response'?f.resp_body_preview:f.req_body_preview;}
      syncLocal();};
    sourceLabel.appendChild(sourceSelect);localBox.append(sourceLabel,statusLabel,headersLabel,bodyLabel,el('p','muted','Request match: no upstream request. Response match: upstream already received the request. Captured previews may be truncated; decoded content is not automatically re-encoded.'));
    form.appendChild(localBox);

    const updateActionUi = () => {
      const act = (draft.action || 'replace').toLowerCase();
      const hideRep = act !== 'replace';
      localBox.classList.toggle('hidden', act !== 'respond');
      repLbl.classList.toggle('hidden', hideRep);
      maxRepLbl.classList.toggle('hidden', hideRep);
    };
    updateActionUi();
    fieldCtrls.action.onchange = () => {
      draft.action = fieldCtrls.action.value;
      syncLocal();
      updateActionUi();
    };

    const r3 = el('div', 'form-row');
    r3.append(mkInput('Process Scope (optional)', 'process', 'text', 'e.g. curl, node, or python (blank = all)'), mkInput('Host Scope (optional)', 'host', 'text', 'e.g. *.example.org (blank = all)'));
    form.appendChild(r3);
    form.appendChild(mkInput('Path Scope (optional)', 'path', 'text', 'e.g. /v1/chat/* (blank = all)'));

    const dryBox = el('div', 'helper-box mt-8');
    dryBox.appendChild(el('div', 'helper-label', 'Preview action'));
    const sampleTa = document.createElement('textarea');
    sampleTa.rows = 3;
    sampleTa.style.width = '100%';
    sampleTa.placeholder = 'Paste sample URI (e.g. https://user:token@example.com/?k=1), headers, or body...';
    if (aiCtx && aiCtx.sample) sampleTa.value = aiCtx.sample;
    if (aiCtx && aiCtx.flowId && state.selectedFlow) {
      const captured = state.selectedFlow;
      const sampleSource = document.createElement('select');
      [['request','Captured request body'],['response','Captured response body'],['decoded_request','Decoded request (preview only)'],['decoded_response','Decoded response (preview only)']].forEach(([v,t])=>{const o=el('option','',t);o.value=v;sampleSource.appendChild(o);});
      sampleSource.value = draft.direction === 'response' ? 'response' : 'request';
      sampleSource.onchange=()=>{const side=sampleSource.value;if(side.startsWith('decoded_')) { sampleTa.value=JSON.stringify(captured.dissection?.[side] ?? null,null,2); }
        else {sampleTa.value=(side==='response'?captured.resp_body_preview:captured.req_body_preview)||'';draft.direction=side;fieldCtrls.direction.value=side;}};
      const lbl=el('label','','Test sample source');lbl.appendChild(sampleSource);dryBox.appendChild(lbl);
    }
    const dryOut = el('pre', 'code-block hidden');
    const dryBtn = el('button', 'btn btn-xs mt-8', 'Test Pattern');
    dryBtn.onclick = async () => withButtonLoading(dryBtn, 'Testing...', async () => {
      try {
        const res = await api('/api/rewrites/test', {
          method: 'POST',
          body: { rule: draft, sample: sampleTa.value, input_format: 'text' },
        });
        dryOut.textContent = `Matches: ${res.count} (action=${(res.action || draft.action).toUpperCase()}, delta ${res.bytes_delta} B)\nResult:\n${res.output}`;
        if(res.local_response) dryOut.textContent += "\nLocal response:\n"+JSON.stringify(res.local_response,null,2);
        dryOut.classList.remove('hidden');
      } catch (e) {
        dryOut.textContent = `Error: ${e.message}`;
        dryOut.classList.remove('hidden');
      }
    });
    dryBox.append(sampleTa, dryBtn, dryOut);
    form.appendChild(dryBox);

    let lastSuggestedDiff = '';
    aiGenBtn.onclick = async () => withButtonLoading(aiGenBtn, 'Generating...', async () => {
      const intent = aiIntentInp.value.trim();
      if (!intent) {
        aiStatus.textContent = 'Enter a short description of the rule first.';
        return;
      }
      aiStatus.textContent = 'Redacting sample & querying AI LLM...';
      aiRawInspectorSlot.textContent = '';
      try {
        const res = await api('/api/ai/rewrites/suggest', {
          method: 'POST',
          body: {
            intent,
            flow_id: (aiCtx && aiCtx.flowId) || null,
            sample: sampleTa.value || null,
            direction: draft.direction,
            part: draft.part,
            host: draft.host || null,
            process: draft.process || null,
            path: draft.path || null,
          },
        });
        const r = res.rule;
        if (r) {
          ['name', 'description', 'action', 'direction', 'part', 'match_type', 'pattern', 'replacement', 'max_replacements', 'process', 'host', 'path'].forEach((k) => {
            if (r[k] !== undefined && r[k] !== null) {
              draft[k] = r[k];
              if (fieldCtrls[k]) fieldCtrls[k].value = String(r[k]);
            }
          });
          if (r.local_response) {
            draft.local_response = r.local_response;
            statusInput.value = r.local_response.status;
            headersInput.value = (r.local_response.headers || []).map(([k, v]) => `${k}: ${v}`).join('\n');
            bodyInput.value = r.local_response.body || '';
          } else {
            draft.local_response = null;
            statusInput.value = 200;
            headersInput.value = 'content-type: application/json';
            bodyInput.value = '';
          }
          syncLocal();
          syncCheckboxesFromPart(draft.part);
          updateActionUi();
          if (typeof r.case_sensitive === 'boolean') draft.case_sensitive = r.case_sensitive;
          draft.ai_generated = true;
          draft.ai_topic = intent;
        }
        lastSuggestedDiff = res.diff || '';
        const provInfo = res.provider_name ? `${res.provider_name} · ${res.model || 'LLM'}` : (res.model || 'LLM');
        aiStatus.textContent = `Drafted by ${provInfo} (${res.latency_ms ?? 0} ms) — review fields & raw response below.`;
        if (res.llm_meta) {
          aiRawInspectorSlot.appendChild(renderRawLlmInspector(res.llm_meta));
        }
        if (res.dry_run) {
          dryOut.textContent = `AI Dry-Run Matches: ${res.dry_run.count} (action=${(res.dry_run.action || draft.action).toUpperCase()}, delta ${res.dry_run.bytes_delta} B)\nResult:\n${res.dry_run.output}`;
          dryOut.classList.remove('hidden');
        }
      } catch (e) {
        aiStatus.textContent = `Error: ${e.message}`;
        const errMeta = e.data && typeof e.data === 'object' ? e.data.llm_meta : null;
        if (errMeta) {
          const det = renderRawLlmInspector(errMeta);
          det.open = true;
          aiRawInspectorSlot.appendChild(det);
        }
      }
    });

    mb.appendChild(form);

    const mf = $('modal-foot');
    mf.textContent = '';
    const cancel = el('button', 'btn btn-sm', 'Cancel');
    cancel.onclick = closeModal;
    const save = el('button', 'btn btn-sm btn-primary', 'Review & Save Rule');
    save.onclick = () => {
      if (!draft.name || !draft.name.trim()) {
        toast('Rule Name is required');
        return;
      }
      syncLocal();
      if (!draft.pattern) {
        toast('Find Pattern cannot be empty');
        return;
      }
      const actLow = (draft.action || 'replace').toLowerCase();
      const isBlock = actLow === 'block';
      const isSinkhole = actLow === 'sinkhole';
      const rewritesFile = (state.meta && state.meta.paths && state.meta.paths.rewrites_file) || 'rewrites.yaml';
      const synthDiff = (draft.action === "respond" ? JSON.stringify(draft, null, 2) : lastSuggestedDiff) || `--- a/rewrites.yaml\n+++ b/rewrites.yaml\n@@ -1,1 +1,7 @@\n+  - name: "${draft.name}"\n+    action: "${draft.action}"\n+    direction: "${draft.direction}"\n+    part: "${draft.part}"\n+    match_type: "${draft.match_type}"\n+    pattern: ${JSON.stringify(draft.pattern)}\n+    replacement: ${JSON.stringify((isBlock || isSinkhole) ? '' : draft.replacement)}`;
      const actLabel = draft.action === 'respond' ? 'Respond locally' : (isBlock ? 'Block' : (isSinkhole ? 'Telemetry sinkhole (200 OK)' : 'Replace'));
      openUniversalConfirmModal({
        title: `Confirm ${actLabel} Rule: ${draft.name}`,
        actionType: draft.id ? 'UPDATE_REWRITE_RULE' : (isBlock ? 'CREATE_BLOCK_RULE' : (isSinkhole ? 'CREATE_SINKHOLE_RULE' : 'CREATE_REWRITE_RULE')),
        targetModule: 'Match & Act',
        targetFile: rewritesFile,
        summaryText: `${draft.id ? 'Update' : 'Create'} ${actLabel} rule '${draft.name}' (${draft.direction}/${draft.part}, ${draft.match_type}).`,
        diffText: synthDiff,
        rulesPreview: [draft],
        confirmLabel: 'Confirm & Save Rule',
        onConfirm: async () => {
          try {
            const res = await api('/api/rewrites', { method: 'POST', body: draft });
            const savedRule = res.rule || draft;
            state.focusedRuleId = savedRule.id;
            await refreshRewrites();
            const deepLinks = [
              { label: `Jump to Rule '${savedRule.name}'`, hash: `#tab=rewrites&rule=${savedRule.id}` },
            ];
            if (aiCtx && aiCtx.flowId) {
              deepLinks.push({ label: `Return to Flow ${aiCtx.flowId}`, hash: `#tab=live&flow=${aiCtx.flowId}` });
            }
            recordPostActionAudit({
              whatWasDone: `${draft.id ? 'Updated' : 'Created'} ${isBlock ? 'Find & Block' : 'Match & Act'} rule '${savedRule.name}' (${savedRule.id})`,
              targetModule: 'Match & Act',
              targetFile: rewritesFile,
              deepLinks,
              showModalSummary: true,
            });
          } catch (e) { toast(`Error: ${e.message}`); }
        },
      });
    };
    mf.append(cancel, save);
    $('modal-backdrop').classList.remove('hidden');
  }

  /* ---------- 1.2 Global AI Assistant Modal (Topic -> Validated Staged Rules Contract) ---------- */
  function openGlobalAiAssistantModal(prefillTopic = '', prefillHost = '', prefillProc = '') {
    $('modal-title').textContent = 'Global AI Rule Assistant — Topic → Structured Rules Contract';
    const mb = $('modal-body');
    mb.textContent = '';

    const intro = el('div', 'confirm-summary-box');
    intro.appendChild(el('strong', '', 'Topic-Driven Match & Act Rule Generator (Secrets Redacted)'));
    intro.appendChild(el('div', 'muted', 'Describe a security, privacy, or protocol-rewriting goal. Glasstap validates the AI response against the strict RewriteRule JSON schema and stages all generated rules in an INACTIVE state (grouped & highlighted together) so you can inspect and explicitly activate them.'));
    mb.appendChild(intro);

    const form = el('div', 'form-grid');
    const presetRow = el('div', 'ai-preset-row');
    presetRow.appendChild(el('span', 'helper-label', 'Quick Topics:'));
    const topicPresets = [
      'Block telemetry beacons & redact user_id, client_id, and device_id fields',
      'Redact inline auth tokens, api_key, and access_token fields in outbound JSON',
      'Normalize outbound User-Agent and strip X-Telemetry / tracking headers',
    ];
    let topicTa;
    topicPresets.forEach((tp) => {
      const b = el('button', 'ai-preset-btn', tp);
      b.type = 'button';
      b.onclick = () => { if (topicTa) topicTa.value = tp; };
      presetRow.appendChild(b);
    });
    form.appendChild(presetRow);

    const lblTopic = el('label', '', 'Topic / Security & Privacy Goal');
    topicTa = document.createElement('textarea');
    topicTa.className = 'ai-resizable-textarea';
    topicTa.rows = 3;
    topicTa.value = prefillTopic;
    topicTa.placeholder = 'e.g. "Block telemetry beacons to X and redact user_id/device_id identifiers" or "Redact auth tokens in Y"...';
    lblTopic.appendChild(topicTa);
    form.appendChild(lblTopic);

    const rScope = el('div', 'form-row');
    const lblProc = el('label', '', 'Process Scope Hint (optional)');
    const inpProc = document.createElement('input');
    inpProc.type = 'text';
    inpProc.value = prefillProc;
    inpProc.placeholder = 'e.g. node, python, curl (blank = any)';
    lblProc.appendChild(inpProc);

    const lblHost = el('label', '', 'Host Scope Hint (optional)');
    const inpHost = document.createElement('input');
    inpHost.type = 'text';
    inpHost.value = prefillHost;
    inpHost.placeholder = 'e.g. *.chatgpt.com or *.kimi.com';
    lblHost.appendChild(inpHost);
    rScope.append(lblProc, lblHost);
    form.appendChild(rScope);

    const genBtnRow = el('div', 'btn-row wrap');
    const genBtn = el('button', 'btn btn-sm btn-primary', 'Generate Structured Rules Contract');
    genBtn.type = 'button';
    const genStatus = el('span', 'muted');
    genBtnRow.append(genBtn, genStatus);
    form.appendChild(genBtnRow);

    const contractBox = el('div', 'mt-12');
    form.appendChild(contractBox);
    mb.appendChild(form);

    let generatedBatch = null;

    const mf = $('modal-foot');
    mf.textContent = '';
    const cancel = el('button', 'btn btn-sm', 'Close');
    cancel.onclick = closeModal;
    const reviewStageBtn = el('button', 'btn btn-sm btn-primary hidden', 'Review & Stage Rules (Inactive)');
    mf.append(cancel, reviewStageBtn);

    genBtn.onclick = async () => withButtonLoading(genBtn, 'Generating Contract...', async () => {
      const topic = topicTa.value.trim();
      if (!topic) {
        genStatus.textContent = 'Please describe a topic or goal first.';
        return;
      }
      genStatus.textContent = 'Generating & validating structured RewriteRule contract...';
      contractBox.textContent = '';
      reviewStageBtn.classList.add('hidden');
      try {
        const res = await api('/api/ai/rewrites/generate-batch', {
          method: 'POST',
          body: {
            topic,
            process: inpProc.value.trim() || null,
            host: inpHost.value.trim() || null,
          },
        });
        generatedBatch = res;
        genStatus.textContent = `Validated ${res.rules.length} rule(s) in batch ${res.batch_id}.`;

        const card = el('div', 'ai-analysis-card');
        const head = el('div', 'btn-row wrap');
        head.append(
          el('span', 'badge badge-ok', 'CONTRACT VALIDATED'),
          el('span', 'badge badge-purple', `Batch ${res.batch_id} · ${res.rules.length} Staged Rule(s)`),
          el('strong', '', res.summary || '')
        );
        card.appendChild(head);
        if (res.rationale) card.appendChild(el('div', 'muted', res.rationale));

        const tblWrap = el('div', 'table-wrap-auto mt-8');
        const tbl = el('table', 'data-table');
        const thead = el('thead');
        const htr = el('tr');
        ['Initial State', 'Name', 'Direction / Part', 'Type', 'Scope', 'Pattern -> Action'].forEach((h) => htr.appendChild(el('th', '', h)));
        thead.appendChild(htr);
        const tb = el('tbody');
        (res.rules || []).forEach((r) => {
          const tr = el('tr', 'ai-staged-row');
          const tdS = el('td');
          tdS.appendChild(el('span', 'badge badge-purple', 'STAGED (OFF)'));
          tr.appendChild(tdS);
          const tdN = el('td');
          tdN.appendChild(el('strong', '', r.name));
          if (r.description) tdN.appendChild(el('span', 'cell-sub', r.description));
          tr.appendChild(tdN);
          tr.appendChild(el('td', '', `${r.direction}/${r.part}`));
          tr.appendChild(el('td', '', r.match_type));
          tr.appendChild(el('td', 'cell-host', `${r.process || '*'} / ${r.host || '*'} / ${r.path || '*'}`));
          const actLbl = r.local_response
            ? `${(r.action || 'respond').toUpperCase()} ${r.local_response.status}: ${String(r.local_response.body || '').slice(0, 160)}`
            : (r.action === 'block' ? 'BLOCK' : r.replacement);
          tr.appendChild(el('td', 'cell-host', `${r.pattern} -> ${actLbl}`));
          tb.appendChild(tr);
        });
        tbl.append(thead, tb);
        tblWrap.appendChild(tbl);
        card.appendChild(tblWrap);

        if (res.llm_meta) {
          card.appendChild(renderRawLlmInspector(res.llm_meta));
        }
        contractBox.appendChild(card);
        reviewStageBtn.classList.remove('hidden');
      } catch (e) {
        genStatus.textContent = `Error: ${e.message}`;
        const meta = e.data && typeof e.data === 'object' ? e.data.llm_meta : null;
        if (meta) {
          const det = renderRawLlmInspector(meta);
          det.open = true;
          contractBox.appendChild(det);
        }
      }
    });

    reviewStageBtn.onclick = () => {
      if (!generatedBatch || !generatedBatch.rules || !generatedBatch.rules.length) return;
      openUniversalConfirmModal({
        title: `Confirm Staging AI Rule Batch (${generatedBatch.batch_id})`,
        actionType: 'STAGE_AI_REWRITE_BATCH',
        targetModule: 'Match & Act',
        targetFile: generatedBatch.target_file || 'rewrites.yaml',
        summaryText: `Insert ${generatedBatch.rules.length} AI-generated rule(s) for topic "${generatedBatch.topic}" into Match & Act.`,
        safetyNote: 'SAFE ACTIVATION: All rules in this batch will be inserted in STAGED (inactive) state and visually highlighted together so you can inspect and activate individual rules.',
        diffText: generatedBatch.diff,
        rulesPreview: generatedBatch.rules,
        confirmLabel: `Confirm & Stage ${generatedBatch.rules.length} Rule(s)`,
        onConfirm: async () => {
          try {
            const committed = await api('/api/ai/rewrites/commit-batch', {
              method: 'POST',
              body: {
                rules: generatedBatch.rules,
                batch_id: generatedBatch.batch_id,
                topic: generatedBatch.topic,
              },
            });
            state.focusedBatchId = committed.batch_id;
            await refreshRewrites();
            recordPostActionAudit({
              whatWasDone: `Staged ${committed.added_count} AI Match & Act rule(s) in batch '${committed.batch_id}' (inactive by default)`,
              targetModule: 'Match & Act',
              targetFile: committed.target_file,
              deepLinks: [
                { label: `View Highlighted Batch (${committed.batch_id})`, hash: committed.deep_link || `#tab=rewrites&batch=${committed.batch_id}` },
              ],
              showModalSummary: true,
            });
          } catch (e) {
            toast(`Failed to stage batch: ${e.message}`);
          }
        },
      });
    };

    $('modal-backdrop').classList.remove('hidden');
  }

  /* ---------- Docked AI Analyst Drawer & Agent Tool Protocol (/api/ai/chat) ---------- */
  async function loadAiToolsManifest() {
    try {
      const res = await api('/api/ai/tools');
      state.aiTools = res.tools || [];
      const n = state.aiTools.length;
      if ($('ai-drawer-tool-count')) {
        $('ai-drawer-tool-count').textContent = `${n} tools`;
        $('ai-drawer-tool-count').classList.toggle('hidden', n === 0);
      }
      if ($('ai-drawer-tools-badge')) {
        $('ai-drawer-tools-badge').textContent = `${n} tools`;
        $('ai-drawer-tools-badge').title = state.aiTools.map((t) => t.name).join(', ');
      }
    } catch {}
  }

  function buildUiContext() {
    return {
      active_tab: state.activeTab || 'live',
      live_filter: getActiveLiveFilters(),
      selected_flow_id: state.selectedFlowId || null,
      inspector_open: Boolean(state.selectedFlow),
      inspector_subtab: state.activeSubtab || 'overview',
      pcap_file: ($('pcap-file-select') && $('pcap-file-select').value) || null,
      pcap_filter: ($('pcap-filter') && $('pcap-filter').value.trim()) || null,
      selected_pcap_frame: state.selectedPcapFrame || null,
    };
  }

  function scrollToAiLlmCard() {
    switchTab('control');
    switchControlSubtab('ai');
    const card = $('ai-llm-enabled')?.closest('.panel-card') || $('ai-llm-enabled');
    if (card) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  async function quickEnableAiLlm(retryPrompt) {
    const draft = readLlmDraft();
    draft.enabled = true;
    if (!draft.default_model && aiCatalog.llm_config?.default_model) {
      draft.default_model = aiCatalog.llm_config.default_model;
    }
    if (!draft.base_url && aiCatalog.llm_config?.base_url) {
      draft.base_url = aiCatalog.llm_config.base_url;
    }
    if (!draft.default_model) {
      scrollToAiLlmCard();
      toast('Select a default model first in Control Center -> AI LLM Engine', true);
      return false;
    }
    try {
      const res = await api('/api/ai/config', { method: 'POST', body: { llm: draft } });
      renderAiConfig(res.ai);
      const msgEl = $('ai-llm-msg');
      if (msgEl) {
        msgEl.className = 'status-banner ok mt-12';
        msgEl.textContent = `AI LLM Engine ENABLED (${res.ai?.llm?.default_model || draft.default_model}) and saved.`;
      }
      toast(`AI LLM Engine enabled (${res.ai?.llm?.default_model || draft.default_model})`);
      if (retryPrompt) {
        await sendAiChatMessage(retryPrompt);
      }
      return true;
    } catch (e) {
      toast(`Failed to enable AI LLM: ${e.message}`, true);
      return false;
    }
  }

  function renderAiDrawerContext() {
    const bar = $('ai-drawer-context-bar');
    const chips = $('ai-drawer-chips');
    const ctx = buildUiContext();
    const llm = aiCatalog.llm_config || null;
    if (bar) {
      bar.textContent = '';
      bar.appendChild(el('span', 'badge badge-primary', `Tab: ${ctx.active_tab}`));
      if (llm) {
        if (llm.enabled && llm.default_model) {
          const label = llm.name ? `${llm.name} · ${llm.default_model}` : llm.default_model;
          bar.appendChild(el('span', 'badge badge-ok', label));
        } else if (llm.default_model) {
          bar.appendChild(el('span', 'badge badge-warn', `LLM OFF (${llm.default_model})`));
          const enBtn = el('button', 'btn btn-xs btn-primary', 'Enable LLM');
          enBtn.type = 'button';
          enBtn.onclick = () => quickEnableAiLlm(null);
          bar.appendChild(enBtn);
        } else {
          bar.appendChild(el('span', 'badge badge-warn', 'LLM Unconfigured'));
          const cfgBtn = el('button', 'btn btn-xs', 'Configure');
          cfgBtn.type = 'button';
          cfgBtn.onclick = scrollToAiLlmCard;
          bar.appendChild(cfgBtn);
        }
      }
      if (ctx.active_tab === 'pcap') {
        if (ctx.pcap_file) bar.appendChild(el('span', '', `PCAP: ${ctx.pcap_file}`));
        if (ctx.selected_pcap_frame) bar.appendChild(el('span', '', `Frame #${ctx.selected_pcap_frame}`));
        if (ctx.pcap_filter) bar.appendChild(el('span', '', `Filter: ${ctx.pcap_filter}`));
      } else {
        if (ctx.selected_flow_id) bar.appendChild(el('span', '', `Flow: ${ctx.selected_flow_id}`));
        if (ctx.inspector_open) bar.appendChild(el('span', '', `Subtab: ${ctx.inspector_subtab}`));
        const lf = ctx.live_filter || {};
        if (lf.host || lf.process || lf.q || lf.verdict) bar.appendChild(el('span', 'badge badge-warn', 'Live Filter Active'));
      }
    }
    if (chips) {
      chips.textContent = '';
      const starterList = ctx.active_tab === 'pcap'
        ? [
          ['List PCAPs', 'List available PCAP captures and summarize the active file.'],
          ['Filter HTTP/TLS', 'Filter the active PCAP for HTTP or TLS ClientHello packets.'],
          ['Highlight suspicious', 'Inspect the active PCAP and highlight any suspicious frames with reasons.'],
          ['Explain frame', ctx.selected_pcap_frame ? `Explain frame #${ctx.selected_pcap_frame} in detail.` : 'Inspect and explain the first interesting frame in the active PCAP.'],
        ]
        : [
          ['Find telemetry/beacons', 'Analyze captured traffic patterns to identify telemetry, analytics, or periodic beacon endpoints.'],
          ['Highlight suspicious', 'Find and highlight any suspicious, blocked, or DLP-flagged flows with reasons.'],
          ['Explain selected flow', ctx.selected_flow_id ? `Inspect and explain flow ${ctx.selected_flow_id} in detail.` : 'Inspect the most recent interesting flow and explain what it is doing.'],
          ['Replay & inspect', ctx.selected_flow_id ? `Replay flow ${ctx.selected_flow_id} and summarize the response.` : 'Query recent GET requests so we can pick one to replay.'],
          ['Draft rule', 'Based on recent traffic, recommend and draft the right rule type (policy, fingerprint, semantic rule, or staged rewrite).'],
          ['Clear filters', 'Clear all live traffic filters and highlights.'],
        ];
      starterList.forEach(([label, prompt]) => {
        const b = el('button', 'ai-preset-btn', label);
        b.type = 'button';
        b.onclick = () => sendAiChatMessage(prompt);
        chips.appendChild(b);
      });
    }
  }

  function openAiDrawer() {
    state.aiDrawerOpen = true;
    document.body.classList.add('ai-drawer-open');
    if ($('ai-drawer-resizer')) $('ai-drawer-resizer').classList.remove('hidden');
    if ($('ai-analyst-drawer')) $('ai-analyst-drawer').classList.remove('hidden');
    if ($('btn-ai-drawer-toggle')) $('btn-ai-drawer-toggle').classList.add('active');
    renderAiDrawerContext();
    renderAiChatMessages();
    if ($('ai-drawer-input')) $('ai-drawer-input').focus();
  }

  function closeAiDrawer() {
    state.aiDrawerOpen = false;
    document.body.classList.remove('ai-drawer-open');
    if ($('ai-drawer-resizer')) $('ai-drawer-resizer').classList.add('hidden');
    if ($('ai-analyst-drawer')) $('ai-analyst-drawer').classList.add('hidden');
    if ($('btn-ai-drawer-toggle')) $('btn-ai-drawer-toggle').classList.remove('active');
  }

  function toggleAiDrawer() {
    if (state.aiDrawerOpen) closeAiDrawer();
    else openAiDrawer();
  }

  function appendInlineMarkdown(parent, text) {
    const src = String(text || '');
    const re = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*)/g;
    let last = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      if (m.index > last) {
        parent.appendChild(document.createTextNode(src.slice(last, m.index)));
      }
      const tok = m[0];
      if (tok.startsWith('`') && tok.endsWith('`')) {
        parent.appendChild(el('code', '', tok.slice(1, -1)));
      } else if (tok.startsWith('**') && tok.endsWith('**')) {
        const st = el('strong', '');
        appendInlineMarkdown(st, tok.slice(2, -2));
        parent.appendChild(st);
      } else if (tok.startsWith('*') && tok.endsWith('*')) {
        const em = el('em', '');
        appendInlineMarkdown(em, tok.slice(1, -1));
        parent.appendChild(em);
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
      last = re.lastIndex;
    }
    if (last < src.length) {
      parent.appendChild(document.createTextNode(src.slice(last)));
    }
  }

  function splitMdTableRow(line) {
    const t = line.trim().replace(/^\|/, '').replace(/\|$/, '');
    return t.split('|').map((c) => c.trim());
  }

  function isMdTableSep(line) {
    const cells = splitMdTableRow(line);
    return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
  }

  function renderSafeMarkdown(container, rawText) {
    const wrap = el('div', 'ai-md');
    const lines = String(rawText || '').replace(/\r\n/g, '\n').split('\n');
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed) { i += 1; continue; }

      if (trimmed.startsWith('```')) {
        const codeLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith('```')) {
          codeLines.push(lines[i]);
          i += 1;
        }
        i += 1;
        const pre = el('pre', '');
        pre.appendChild(el('code', '', codeLines.join('\n')));
        wrap.appendChild(pre);
        continue;
      }

      const hm = /^(#{1,4})\s+(.+)$/.exec(trimmed);
      if (hm) {
        const tag = `h${Math.min(4, hm[1].length)}`;
        const h = document.createElement(tag);
        appendInlineMarkdown(h, hm[2]);
        wrap.appendChild(h);
        i += 1;
        continue;
      }

      if (trimmed.includes('|') && i + 1 < lines.length && isMdTableSep(lines[i + 1])) {
        const headers = splitMdTableRow(lines[i]);
        i += 2;
        const tableWrap = el('div', 'ai-md-table-wrap');
        const table = el('table', 'ai-md-table');
        const thead = document.createElement('thead');
        const trH = document.createElement('tr');
        headers.forEach((hc) => {
          const th = document.createElement('th');
          appendInlineMarkdown(th, hc);
          trH.appendChild(th);
        });
        thead.appendChild(trH);
        table.appendChild(thead);
        const tbody = document.createElement('tbody');
        while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
          const rowCells = splitMdTableRow(lines[i]);
          const tr = document.createElement('tr');
          for (let c = 0; c < headers.length; c += 1) {
            const td = document.createElement('td');
            appendInlineMarkdown(td, rowCells[c] || '');
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
          i += 1;
        }
        table.appendChild(tbody);
        tableWrap.appendChild(table);
        wrap.appendChild(tableWrap);
        continue;
      }

      if (/^[-*+]\s+/.test(trimmed)) {
        const ul = document.createElement('ul');
        while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
          const li = document.createElement('li');
          appendInlineMarkdown(li, lines[i].trim().replace(/^[-*+]\s+/, ''));
          ul.appendChild(li);
          i += 1;
        }
        wrap.appendChild(ul);
        continue;
      }

      if (/^\d+\.\s+/.test(trimmed)) {
        const ol = document.createElement('ol');
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          const li = document.createElement('li');
          appendInlineMarkdown(li, lines[i].trim().replace(/^\d+\.\s+/, ''));
          ol.appendChild(li);
          i += 1;
        }
        wrap.appendChild(ol);
        continue;
      }

      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== '' &&
        !lines[i].trim().startsWith('```') &&
        !/^(#{1,4})\s+/.test(lines[i].trim()) &&
        !/^[-*+]\s+/.test(lines[i].trim()) &&
        !/^\d+\.\s+/.test(lines[i].trim()) &&
        !(lines[i].trim().includes('|') && i + 1 < lines.length && isMdTableSep(lines[i + 1]))
      ) {
        pLines.push(lines[i]);
        i += 1;
      }
      const p = document.createElement('p');
      pLines.forEach((pl, idx) => {
        if (idx > 0) p.appendChild(document.createElement('br'));
        appendInlineMarkdown(p, pl);
      });
      wrap.appendChild(p);
    }
    container.appendChild(wrap);
  }

  function renderToolTraceList(card, toolTrace) {
    if (!Array.isArray(toolTrace) || !toolTrace.length) return;
    const trWrap = el('div', 'ai-tool-trace');
    toolTrace.forEach((t) => {
      const det = document.createElement('details');
      det.className = 'ai-tool-pill';
      const sum = document.createElement('summary');
      if (t.running) {
        sum.appendChild(el('span', 'badge badge-running', 'RUN'));
      } else {
        sum.appendChild(el('span', t.ok ? 'badge badge-ok' : 'badge badge-danger', t.ok ? 'OK' : 'ERR'));
      }
      sum.appendChild(document.createTextNode(` ${t.name}`));
      det.appendChild(sum);
      const pre = el('pre', '', t.running
        ? `Args: ${JSON.stringify(t.arguments || {}, null, 2)}\n\nRunning…`
        : `Args: ${JSON.stringify(t.arguments || {}, null, 2)}\n\nResult: ${t.result_preview || ''}`);
      det.appendChild(pre);
      trWrap.appendChild(det);
    });
    card.appendChild(trWrap);
  }

  function renderAiChatMessages() {
    const box = $('ai-drawer-messages');
    if (!box) return;
    box.textContent = '';
    if (!state.aiChatMessages.length) {
      const empty = el('div', 'muted');
      empty.style.padding = '12px 4px';
      empty.textContent = `Ask the AI Analyst anything about live traffic, selected flows, or PCAP captures. The model invokes ${state.brand?.app_name || 'Glasstap'} tools directly to filter, highlight, analyze patterns, replay requests, or create rules.`;
      box.appendChild(empty);
      return;
    }
    state.aiChatMessages.forEach((m, idx) => {
      const card = el('div', `ai-msg ${m.role === 'user' ? 'ai-msg-user' : (m.error ? 'ai-msg-error' : 'ai-msg-assistant')}`);
      if (m.pending) {
        const statusRow = el('div', 'ai-live-status');
        statusRow.appendChild(el('span', 'ai-live-dot', ''));
        statusRow.appendChild(el('span', '', m.statusText || 'Thinking…'));
        card.appendChild(statusRow);
        renderToolTraceList(card, m.tool_trace);
        box.appendChild(card);
        return;
      }
      if (m.error) {
        card.appendChild(el('strong', '', 'AI Analyst Error'));
        card.appendChild(el('div', 'mt-4', m.content));
        renderToolTraceList(card, m.tool_trace);
        if (m.llm_meta) {
          card.appendChild(renderRawLlmInspector(m.llm_meta));
        }
        const actions = el('div', 'btn-row wrap mt-8');
        const llm = aiCatalog.llm_config;
        if (llm && !llm.enabled && llm.default_model) {
          const prevUser = idx > 0 && state.aiChatMessages[idx - 1]?.role === 'user'
            ? state.aiChatMessages[idx - 1].content
            : (m.retryPrompt || null);
          const enBtn = el('button', 'btn btn-xs btn-primary', prevUser ? 'Enable AI LLM & Retry' : 'Enable AI LLM Now');
          enBtn.type = 'button';
          enBtn.onclick = () => quickEnableAiLlm(prevUser);
          actions.appendChild(enBtn);
        } else if (m.retryPrompt) {
          const retryBtn = el('button', 'btn btn-xs btn-primary', 'Retry');
          retryBtn.type = 'button';
          retryBtn.onclick = () => {
            const prompt = m.retryPrompt;
            if (state.aiChatMessages[state.aiChatMessages.length - 1] === m) {
              state.aiChatMessages.pop();
              const prev = state.aiChatMessages[state.aiChatMessages.length - 1];
              if (prev && prev.role === 'user' && prev.content === prompt) {
                state.aiChatMessages.pop();
              }
            }
            sendAiChatMessage(prompt);
          };
          actions.appendChild(retryBtn);
        }
        const cfgBtn = el('button', 'btn btn-xs', 'Open AI LLM Config');
        cfgBtn.type = 'button';
        cfgBtn.onclick = scrollToAiLlmCard;
        actions.appendChild(cfgBtn);
        card.appendChild(actions);
        box.appendChild(card);
        return;
      }

      if (m.role === 'user') {
        card.appendChild(el('div', '', m.content || ''));
      } else {
        renderSafeMarkdown(card, m.content || '');
      }

      renderToolTraceList(card, m.tool_trace);

      if (Array.isArray(m.ui_actions)) {
        m.ui_actions.filter((a) => a && a.type === 'replay_result').forEach((a) => {
          const rBox = el('div', 'helper-box mt-8');
          const req = a.request || {};
          const resp = a.response || {};
          rBox.appendChild(el('div', 'helper-label', `Replay: ${req.method || 'GET'} ${req.scheme || 'https'}://${req.host || ''}${req.path || '/'} -> HTTP ${resp.status_code || '-'}`));
          if (resp.body_preview) {
            const pre = el('pre', 'raw-llm-pre', resp.body_preview.slice(0, 1200));
            rBox.appendChild(pre);
          }
          card.appendChild(rBox);
        });
      }

      if (m.llm_meta) {
        card.appendChild(renderRawLlmInspector(m.llm_meta));
      }
      box.appendChild(card);
    });
    box.scrollTop = box.scrollHeight;
  }

  function applyAiUiActions(actions) {
    if (!Array.isArray(actions) || !actions.length) return;
    actions.forEach((act) => {
      if (!act || !act.type) return;
      if (act.type === 'set_live_filter') {
        const lf = act.filter || {};
        state.aiLiveFilter = lf;
        if ($('flow-search')) $('flow-search').value = lf.q || '';
        if ($('flow-filter-host')) $('flow-filter-host').value = lf.host || '';
        if ($('flow-filter-process')) {
          if (lf.process && !Array.from($('flow-filter-process').options).some((o) => o.value === lf.process)) {
            const o = el('option', '', lf.process); o.value = lf.process; $('flow-filter-process').appendChild(o);
          }
          $('flow-filter-process').value = lf.process || '';
        }
        if ($('flow-filter-verdict')) $('flow-filter-verdict').value = (lf.verdict && lf.verdict !== 'REWRITTEN') ? lf.verdict : '';
        if ($('flow-filter-rewritten')) $('flow-filter-rewritten').checked = Boolean(lf.rewritten || lf.verdict === 'REWRITTEN');
        refreshFlows();
        return;
      }
      if (act.type === 'clear_live_filter') {
        clearLiveAiQuery();
        return;
      }
      if (act.type === 'highlight_flows') {
        const ids = Array.isArray(act.flow_ids) ? act.flow_ids : [];
        const color = act.color || 'amber';
        const reason = act.reason || 'AI Highlighted';
        ids.forEach((id) => { state.aiHighlights[id] = { color, reason }; });
        if (act.focus_highlighted) state.highlightedOnly = true;
        renderActiveFilterStrip();
        renderFlowsTable();
        return;
      }
      if (act.type === 'clear_flow_highlights') {
        state.aiHighlights = {};
        state.highlightedOnly = false;
        renderActiveFilterStrip();
        renderFlowsTable();
        return;
      }
      if (act.type === 'open_flow' && act.flow_id) {
        if (state.activeTab !== 'live') switchTab('live');
        if (act.subtab) {
          state.activeSubtab = act.subtab;
          document.querySelectorAll('.subtab-btn').forEach((x) => x.classList.toggle('active', x.dataset.subtab === act.subtab));
        }
        selectFlow(act.flow_id);
        return;
      }
      if (act.type === 'set_pcap_filter') {
        if (state.activeTab !== 'pcap') switchTab('pcap');
        if ($('pcap-file-select') && act.file) $('pcap-file-select').value = act.file;
        if ($('pcap-filter')) $('pcap-filter').value = act.filter || '';
        if ($('btn-pcap-ai-query-clear')) $('btn-pcap-ai-query-clear').classList.toggle('hidden', !(act.filter || '').trim());
        loadPcapFrames();
        return;
      }
      if (act.type === 'highlight_pcap_frames') {
        const nums = Array.isArray(act.frame_nums) ? act.frame_nums : [];
        nums.forEach((n) => {
          state.pcapHighlights[String(n)] = { color: act.color || 'amber', reason: act.reason || 'AI Highlighted' };
        });
        if ($('btn-pcap-clear-highlights')) $('btn-pcap-clear-highlights').classList.toggle('hidden', Object.keys(state.pcapHighlights).length === 0);
        if ($('pcap-file-select') && $('pcap-file-select').value) loadPcapFrames();
        return;
      }
      if (act.type === 'propose_policy') {
        openPolicyPreview(act.service || 'global', act.domain, act.action === 'block_domain' ? 'block' : act.action, act.process, null, act.path_pattern);
        return;
      }
      if (act.type === 'propose_policy_yaml' && act.new_yaml) {
        const policyPath = (state.meta && state.meta.paths && state.meta.paths.policy_file) || 'egress.yaml';
        openUniversalConfirmModal({
          title: `Confirm Policy Service Update: ${act.service} (${(act.operation || 'merge').toUpperCase()})`,
          actionType: 'POLICY_SERVICE_UPDATE',
          targetModule: 'Policy & Guard',
          targetFile: policyPath,
          summaryText: `Apply ${act.operation || 'merge'} update to '${act.service}' in egress.yaml.`,
          safetyNote: 'A timestamped backup of egress.yaml will be saved automatically before applying.',
          diffText: act.diff || '',
          confirmLabel: 'Confirm & Apply to Policy',
          onConfirm: async () => {
            await api('/api/policy', { method: 'PUT', body: { yaml: act.new_yaml } });
            refreshPolicy();
            refreshEndpoints();
            closeModal();
            toast(`Updated policy service '${act.service}'`);
          },
        });
        return;
      }
      if (act.type === 'propose_tls_bypass' && act.domain) {
        addHostToTlsPassthrough(act.domain);
        return;
      }
      if (act.type === 'refresh_rules') {
        if (act.layer === 'policy') refreshPolicy();
        if (act.layer === 'tls_bypass') { refreshTlsBypassPanel(); refreshControlStatus(); }
        if (act.layer === 'rewrites') {
          if (act.rule_id) state.focusedRuleId = act.rule_id;
          refreshRewrites();
          toast('AI created a staged Match & Act rule (disabled until you activate it)');
        }
        if (act.layer === 'fingerprints') { refreshFingerprints(); toast('Fingerprint rule created'); }
        if (act.layer === 'dissectors') { refreshDissectors(); toast('Dissector rule created'); }
        if (act.layer === 'semantic') { refreshSemanticRules(); toast('Semantic decision rule created'); }
      }
    });
  }

  async function sendAiChatMessage(textOverride) {
    const inp = $('ai-drawer-input');
    const text = (textOverride !== undefined ? textOverride : (inp ? inp.value : '')).trim();
    if (!text) return;
    if (!state.aiDrawerOpen) openAiDrawer();
    if (textOverride === undefined && inp) inp.value = '';

    state.aiChatHistory.push({ role: 'user', content: text });
    state.aiChatMessages.push({ role: 'user', content: text });
    const pendingMsg = {
      role: 'assistant',
      pending: true,
      statusText: 'Calling model (step 1)…',
      content: '',
      tool_trace: [],
      ui_actions: [],
      llm_meta: null,
    };
    state.aiChatMessages.push(pendingMsg);
    renderAiChatMessages();

    const maskSecrets = $('ai-drawer-mask-secrets') ? $('ai-drawer-mask-secrets').checked : true;
    const autoApply = $('ai-drawer-auto-apply') ? $('ai-drawer-auto-apply').checked : false;
    const reqBody = {
      messages: state.aiChatHistory.slice(-16),
      ui_context: buildUiContext(),
      allow_unmasked: !maskSecrets,
      auto_execute_mutations: autoApply,
    };

    const finalizeError = (errMsg, toolTrace, llmMeta) => {
      state.aiChatHistory.pop();
      delete pendingMsg.pending;
      delete pendingMsg.statusText;
      pendingMsg.error = true;
      pendingMsg.content = errMsg || 'AI chat request failed';
      pendingMsg.tool_trace = Array.isArray(toolTrace)
        ? toolTrace.map((t) => (t && t.running ? Object.assign({}, t, { running: false, ok: false }) : t))
        : [];
      pendingMsg.llm_meta = llmMeta || null;
      pendingMsg.retryPrompt = text;
      renderAiChatMessages();
    };

    const finalizeDone = (res) => {
      const reply = res.reply || '(No response text)';
      delete pendingMsg.pending;
      delete pendingMsg.statusText;
      pendingMsg.content = reply;
      pendingMsg.tool_trace = Array.isArray(res.tool_trace) ? res.tool_trace : [];
      pendingMsg.ui_actions = Array.isArray(res.ui_actions) ? res.ui_actions : [];
      pendingMsg.llm_meta = res.llm_meta || null;
      state.aiChatHistory.push({ role: 'assistant', content: reply });
      renderAiChatMessages();
      applyAiUiActions(pendingMsg.ui_actions);
    };

    await withButtonLoading($('btn-ai-drawer-send'), 'Thinking...', async () => {
      try {
        const headers = { 'Content-Type': 'application/json' };
        if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
        const streamRes = await fetch('/api/ai/chat/stream', {
          method: 'POST',
          headers,
          body: JSON.stringify(reqBody),
        });
        if (streamRes.status === 401) {
          showAuthOverlay('Session token required or expired.');
          throw new Error('Unauthorized');
        }
        if (streamRes.status === 404 || streamRes.status === 405 || !streamRes.body) {
          const res = await api('/api/ai/chat', { method: 'POST', body: reqBody });
          finalizeDone(res);
          return;
        }
        if (!streamRes.ok) {
          const ct = streamRes.headers.get('content-type') || '';
          const data = ct.includes('application/json') ? await streamRes.json() : await streamRes.text();
          const err = new Error((data && (data.error || data.message)) || `HTTP ${streamRes.status}`);
          err.status = streamRes.status;
          err.data = data;
          throw err;
        }

        const reader = streamRes.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buf = '';
        let finished = false;

        const handleEventLine = (line) => {
          const trimmed = line.trim();
          if (!trimmed) return;
          let ev;
          try {
            ev = JSON.parse(trimmed);
          } catch (_) {
            return;
          }
          if (!ev || !ev.type) return;
          if (ev.type === 'status') {
            pendingMsg.statusText = ev.message || 'Thinking…';
            renderAiChatMessages();
          } else if (ev.type === 'tool_start') {
            pendingMsg.tool_trace.push({
              id: ev.id || '',
              name: ev.name || 'tool',
              arguments: ev.arguments || {},
              running: true,
              ok: true,
              result_preview: '',
            });
            pendingMsg.statusText = `Running ${ev.name || 'tool'}…`;
            renderAiChatMessages();
          } else if (ev.type === 'tool_result') {
            const entry = ev.entry || {};
            const idx = pendingMsg.tool_trace.findIndex((t) => t.running && ((entry.id && t.id === entry.id) || t.name === entry.name));
            if (idx >= 0) {
              pendingMsg.tool_trace[idx] = entry;
            } else {
              pendingMsg.tool_trace.push(entry);
            }
            renderAiChatMessages();
          } else if (ev.type === 'done') {
            finished = true;
            finalizeDone(ev.result || {});
          } else if (ev.type === 'error') {
            finished = true;
            finalizeError(
              ev.error || 'AI chat request failed',
              Array.isArray(ev.tool_trace) && ev.tool_trace.length ? ev.tool_trace : pendingMsg.tool_trace,
              ev.llm_meta || null
            );
          }
        };

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let nl = buf.indexOf('\n');
          while (nl >= 0) {
            handleEventLine(buf.slice(0, nl));
            buf = buf.slice(nl + 1);
            nl = buf.indexOf('\n');
          }
        }
        buf += decoder.decode();
        if (buf.trim()) handleEventLine(buf);
        if (!finished) {
          finalizeError('AI chat stream ended unexpectedly', pendingMsg.tool_trace, pendingMsg.llm_meta);
        }
      } catch (e) {
        const preservedTrace = Array.isArray(e.data?.tool_trace) && e.data.tool_trace.length
          ? e.data.tool_trace
          : pendingMsg.tool_trace;
        finalizeError(e.message || 'AI chat request failed', preservedTrace, e.data?.llm_meta || null);
      }
    });
  }

  /* ---------- Quick Bars in Live View & PCAP Viewer (route to AI Analyst) ---------- */
  async function runLiveAiQuery() {
    const inp = $('live-ai-query-input');
    if (!inp) return;
    const query = inp.value.trim();
    if (!query) {
      openAiDrawer();
      return;
    }
    inp.value = '';
    openAiDrawer();
    await sendAiChatMessage(query);
  }

  function clearLiveAiQuery() {
    state.aiLiveFilter = {};
    state.highlightedOnly = false;
    if ($('live-ai-query-input')) $('live-ai-query-input').value = '';
    if ($('flow-search')) $('flow-search').value = '';
    if ($('flow-filter-host')) $('flow-filter-host').value = '';
    if ($('flow-filter-process')) $('flow-filter-process').value = '';
    if ($('flow-filter-verdict')) $('flow-filter-verdict').value = '';
    if ($('flow-filter-rewritten')) $('flow-filter-rewritten').checked = false;
    if ($('live-ai-query-meta')) $('live-ai-query-meta').classList.add('hidden');
    if ($('btn-live-ai-query-clear')) $('btn-live-ai-query-clear').classList.add('hidden');
    syncKpiFilterActive();
    refreshFlows();
  }

  async function runPcapAiQuery() {
    const inp = $('pcap-ai-query-input');
    if (!inp) return;
    const query = inp.value.trim();
    if (!query) {
      openAiDrawer();
      return;
    }
    inp.value = '';
    openAiDrawer();
    await sendAiChatMessage(query);
  }

  function clearPcapAiQuery() {
    if ($('pcap-ai-query-input')) $('pcap-ai-query-input').value = '';
    if ($('pcap-filter')) $('pcap-filter').value = '';
    if ($('pcap-ai-query-meta')) $('pcap-ai-query-meta').classList.add('hidden');
    if ($('btn-pcap-ai-query-clear')) $('btn-pcap-ai-query-clear').classList.add('hidden');
    if ($('pcap-file-select') && $('pcap-file-select').value) {
      loadPcapFrames();
    }
  }

  /* ---------- 1.4 Per-Packet / Flow Inspector AI Action Button ---------- */
  function renderFlowAiWorkbench(flow) {
    const panel = $('insp-ai-workbench-panel');
    if (!panel || !flow) return;
    panel.classList.toggle('hidden', !state.flowAiOpen);
    if (!state.flowAiOpen) return;

    panel.textContent = '';
    const head = el('div', 'btn-row wrap');
    head.appendChild(el('span', 'badge badge-purple', `✨ Contextual AI Flow Assistant · ${flow.id}`));
    head.appendChild(el('span', 'muted', 'Secrets redacted · Fed with flow metadata, Tier 1/Tier 2 dissection & payload'));
    const closeBtn = el('button', 'btn btn-xs btn-ghost', 'Hide AI Panel');
    closeBtn.style.marginLeft = 'auto';
    closeBtn.onclick = () => {
      state.flowAiOpen = false;
      panel.classList.add('hidden');
    };
    head.appendChild(closeBtn);
    panel.appendChild(head);

    const presetRow = el('div', 'ai-preset-row');
    const presets = [
      ['explain', 'What is this traffic?'],
      ['decode', 'Help me decode this payload'],
      ['security', 'Is this suspicious or leaking sensitive data?'],
      ['suggest_rules', 'Create Match & Act rules to describe, redact, or block this pattern'],
    ];
    const resultSlot = el('div');
    let customTa;

    const executeAsk = async (presetKey, customText, btnEl) => {
      await withButtonLoading(btnEl, 'Analyzing Flow...', async () => {
        try {
          const res = await api('/api/ai/flows/ask', {
            method: 'POST',
            body: {
              flow_id: flow.id,
              preset: presetKey,
              question: customText || null,
              tier2_summary: flow.tier2_sharkd || null,
            },
          });
          state.flowAiCache[flow.id] = res;
          renderFlowAiAnalysisCard(resultSlot, flow, res);
        } catch (e) {
          toast(`AI Flow Assistant Error: ${e.message}`);
        }
      });
    };

    presets.forEach(([key, label]) => {
      const b = el('button', 'ai-preset-btn', label);
      b.type = 'button';
      b.onclick = () => executeAsk(key, label, b);
      presetRow.appendChild(b);
    });
    panel.appendChild(presetRow);

    const askRow = el('div', 'btn-row wrap');
    customTa = document.createElement('textarea');
    customTa.className = 'ai-resizable-textarea';
    customTa.rows = 2;
    customTa.style.flex = '1';
    customTa.placeholder = `Ask any question about ${flow.method} ${flow.host}${flow.path} (secrets automatically redacted)...`;
    const askBtn = el('button', 'btn btn-sm btn-primary', 'Ask AI');
    askBtn.type = 'button';
    askBtn.onclick = () => {
      const q = customTa.value.trim();
      if (!q) {
        toast('Type a question or click one of the quick-action presets above');
        return;
      }
      executeAsk('custom', q, askBtn);
    };
    askRow.append(customTa, askBtn);
    panel.appendChild(askRow);
    panel.appendChild(resultSlot);

    if (state.flowAiCache[flow.id]) {
      renderFlowAiAnalysisCard(resultSlot, flow, state.flowAiCache[flow.id]);
    }
  }

  function renderFlowAiAnalysisCard(container, flow, res) {
    container.textContent = '';
    if (!res || !res.analysis) return;
    const a = res.analysis;
    const card = el('div', 'ai-analysis-card');

    const top = el('div', 'btn-row wrap');
    const riskCls = a.risk_level === 'high' ? 'badge badge-danger'
      : a.risk_level === 'medium' ? 'badge badge-warn'
      : 'badge badge-ok';
    top.append(
      el('strong', '', a.title || 'AI Flow Analysis'),
      el('span', riskCls, `RISK: ${(a.risk_level || 'info').toUpperCase()}`)
    );
    card.appendChild(top);
    card.appendChild(el('div', '', a.answer || ''));

    if (Array.isArray(a.decoded_insights) && a.decoded_insights.length) {
      const ul = el('ul', 'mt-4');
      ul.style.margin = '4px 0 4px 18px';
      a.decoded_insights.forEach((item) => ul.appendChild(el('li', '', item)));
      card.appendChild(ul);
    }
    if (Array.isArray(a.security_findings) && a.security_findings.length) {
      const fBox = el('div', 'helper-box');
      fBox.appendChild(el('div', 'helper-label', 'Security & Privacy Assessment:'));
      a.security_findings.forEach((sf) => fBox.appendChild(el('div', 'muted', `• ${sf}`)));
      card.appendChild(fBox);
    }

    const actionRow = el('div', 'btn-row wrap mt-4');
    if (Array.isArray(a.suggested_rewrites) && a.suggested_rewrites.length) {
      const stageBtn = el('button', 'btn btn-xs btn-primary', `Review & Stage ${a.suggested_rewrites.length} Suggested Rewrite Rule(s)`);
      stageBtn.onclick = () => {
        const batchId = (a.suggested_rewrites[0] && a.suggested_rewrites[0].ai_batch_id) || `aib-flow-${flow.id.slice(0, 6)}`;
        openUniversalConfirmModal({
          title: `Confirm Staging Rules from Flow ${flow.id}`,
          actionType: 'STAGE_FLOW_AI_REWRITES',
          targetModule: 'Match & Act',
          targetFile: res.target_file || 'rewrites.yaml',
          summaryText: `Stage ${a.suggested_rewrites.length} AI-suggested Match & Act rule(s) scoped to '${flow.process}' / '${flow.host}'.`,
          safetyNote: 'Rules are created in STAGED (inactive) state and highlighted in Match & Act until you explicitly activate them.',
          diffText: res.rewrites_diff,
          rulesPreview: a.suggested_rewrites,
          confirmLabel: `Confirm & Stage ${a.suggested_rewrites.length} Rule(s)`,
          onConfirm: async () => {
            try {
              const committed = await api('/api/ai/rewrites/commit-batch', {
                method: 'POST',
                body: {
                  rules: a.suggested_rewrites,
                  batch_id: batchId,
                  topic: `Flow ${flow.id} (${flow.host})`,
                },
              });
              state.focusedBatchId = committed.batch_id;
              await refreshRewrites();
              recordPostActionAudit({
                whatWasDone: `Staged ${committed.added_count} Match & Act rule(s) from Flow ${flow.id}`,
                targetModule: 'Match & Act',
                targetFile: committed.target_file,
                deepLinks: [
                  { label: `Jump to Highlighted Rules (${committed.batch_id})`, hash: `#tab=rewrites&batch=${committed.batch_id}` },
                  { label: `Return to Flow ${flow.id}`, hash: `#tab=live&flow=${flow.id}` },
                ],
                showModalSummary: true,
              });
            } catch (e) {
              toast(e.message);
            }
          },
        });
      };
      actionRow.appendChild(stageBtn);
    }

    if (a.suggested_policy && a.suggested_policy.action && a.suggested_policy.action !== 'none') {
      const sp = a.suggested_policy;
      const polBtn = el('button', 'btn btn-xs btn-danger-ghost', `Preview Policy: ${sp.action.toUpperCase()} (${sp.path_pattern || sp.domain})`);
      polBtn.onclick = () => {
        if (sp.action === 'tls_passthrough') {
          addHostToTlsPassthrough(sp.domain);
        } else {
          openPolicyPreview(sp.service || flow.process || 'default', sp.domain || flow.host, sp.action === 'block_domain' ? 'block' : sp.action, flow.process, flow.dst_ip, sp.path_pattern || flow.path);
        }
      };
      actionRow.appendChild(polBtn);
    }

    if (actionRow.childNodes.length) card.appendChild(actionRow);
    if (res.llm_meta) {
      card.appendChild(renderRawLlmInspector(res.llm_meta));
    }
    container.appendChild(card);
  }

  function renderTier2WiresharkTree(container, tier2) {
    container.textContent = '';
    if (!tier2) return;
    const card = el('div', 'panel-card mt-8');
    const hd = el('div', 'card-head');
    const left = el('div');
    left.appendChild(el('h2', '', 'Tier 2 Deep Dissection — Wireshark (sharkd)'));
    const protosNote = (tier2.loaded_protos && tier2.loaded_protos.length)
      ? ` · Custom .proto schemas: ${tier2.loaded_protos.join(', ')}`
      : '';
    left.appendChild(el('p', 'muted', tier2.available
      ? `Dissected ${tier2.dissected_frame_count || 0}/${tier2.frame_count || 0} synthetic frame(s) in ${tier2.latency_ms ?? 0} ms · Protocols: ${(tier2.protocols_detected || []).join(', ') || 'TCP'}${protosNote}`
      : (tier2.error || 'sharkd unavailable')));
    hd.append(left, el('span', tier2.available ? 'badge badge-ok' : 'badge badge-warn', tier2.available ? 'WIRESHARK READY' : 'UNAVAILABLE'));
    card.appendChild(hd);

    if (!tier2.available) {
      card.appendChild(el('div', 'status-banner warn', tier2.error || 'sharkd not installed on host.'));
      container.appendChild(card);
      return;
    }

    const frames = tier2.frames || [];
    if (!frames.length) {
      card.appendChild(el('p', 'muted', 'No dissectable frames returned by sharkd.'));
    } else {
      frames.forEach((fr, idx) => {
        const det = document.createElement('details');
        det.open = idx === 0;
        det.className = 'ai-verbose';
        const sum = document.createElement('summary');
        sum.textContent = `Frame #${fr.num} · ${fr.protocol || 'DATA'} — ${fr.info || ''}`;
        det.appendChild(sum);
        const inner = el('div', 'insp-body');
        renderSharkdNodes(inner, fr.tree || []);
        det.appendChild(inner);
        card.appendChild(det);
      });
    }
    container.appendChild(card);
  }

  function openDissectorFolderModal() {
    $('modal-title').textContent = 'New Custom Dissector (declarative manifest)';
    const mb = $('modal-body');
    mb.textContent = '';
    const form = el('div', 'form-grid');
    const mk = (lbl, val, ph) => {
      const l = el('label', '', lbl);
      const i = document.createElement('input');
      i.type = 'text'; i.value = val || ''; i.placeholder = ph || '';
      l.appendChild(i);
      return { wrap: l, input: i };
    };
    const fId = mk('Dissector ID', '', 'e.g. my_agent_proto');
    const fName = mk('Display Name', '', 'e.g. My Agent Protocol');
    const fDesc = mk('Description', '', 'What protocol or endpoint this dissector handles');
    const fHosts = mk('Hosts (comma-separated)', '', 'api.example.com, *.example.sh');
    const fPaths = mk('Paths (comma-separated)', '', '/v1/agent/, /telemetry');
    const fPluginLbl = el('label', '', 'Decoder Engine');
    const fPlugin = document.createElement('select');
    const builtinEngines = (state.dissectors || []).filter((d) => d.builtin);
    const engineOpts = builtinEngines.length
      ? builtinEngines.map((d) => [d.id, `${d.name} (${d.id})`])
      : [['generic', 'Generic JSON / Protobuf Wire'], ['llm_api', 'LLM API / SSE'], ['otlp_telemetry', 'OTLP / Telemetry Batch'], ['connect_rpc', 'Connect-RPC / gRPC'], ['clearcut', 'Protobuf Clearcut']];
    engineOpts.forEach(([v, t]) => {
      const o = el('option', '', t); o.value = v; fPlugin.appendChild(o);
    });
    fPluginLbl.appendChild(fPlugin);
    form.append(fId.wrap, fName.wrap, fDesc.wrap, fHosts.wrap, fPaths.wrap, fPluginLbl);
    mb.appendChild(el('p', 'muted', 'A custom dissector is a manifest, not a program: it routes flows matching these hosts/paths to one of the built-in decoder engines and labels the result. It is saved as dissectors/<id>/manifest.json in your config directory. For custom wire encodings (codecs, auth token envelopes, gRPC schemas), edit that manifest or install a plugin folder with `dissectors install <dir>`.'));
    mb.appendChild(form);

    const mf = $('modal-foot');
    mf.textContent = '';
    const cancel = el('button', 'btn btn-sm', 'Cancel');
    cancel.onclick = closeModal;
    const save = el('button', 'btn btn-sm btn-primary', 'Save Dissector');
    save.onclick = async () => {
      const splitCsv = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
      try {
        await api('/api/dissectors/folder', {
          method: 'POST',
          body: {
            id: fId.input.value.trim(),
            name: fName.input.value.trim() || fId.input.value.trim(),
            priority: 25,
            category: 'custom',
            enabled: true,
            builtin: false,
            description: fDesc.input.value.trim(),
            hosts: splitCsv(fHosts.input.value),
            paths: splitCsv(fPaths.input.value),
            delegate_plugin: fPlugin.value,
          },
        });
        closeModal();
        await refreshDissectors();
        toast(`Saved custom dissector '${fId.input.value.trim()}'`);
      } catch (e) { toast(e.message); }
    };
    mf.append(cancel, save);
    $('modal-backdrop').classList.remove('hidden');
  }

  async function refreshDissectors() {
    try {
      const res = await api('/api/dissectors');
      state.dissectors = res.dissectors || [];
      state.optionalDissectorPlugins = res.optional_plugins || [];
      const box = $('dissector-cards');
      box.textContent = '';
      state.dissectors.forEach((d) => {
        const item = el('div', 'dissector-item');
        const head = el('div', 'dissector-item-head');
        const badges = el('div', 'btn-row wrap');
        if (d.category) badges.appendChild(el('span', 'badge badge-primary', d.category));
        if (!d.builtin) badges.appendChild(el('span', 'badge badge-warn', 'plugin'));
        badges.appendChild(el('span', 'badge', `priority ${d.priority ?? '-'}`));
        if (d.folder) badges.appendChild(el('span', 'badge mono', d.folder));

        const toggleBtn = el('button', d.enabled !== false ? 'btn btn-xs btn-ok' : 'btn btn-xs', d.enabled !== false ? 'Enabled' : 'Disabled');
        toggleBtn.type = 'button';
        toggleBtn.onclick = async () => {
          try {
            const next = d.enabled === false;
            await api(`/api/dissectors/${encodeURIComponent(d.id)}/toggle`, {
              method: 'POST',
              body: { enabled: next },
            });
            await refreshDissectors();
            toast(`${next ? 'Enabled' : 'Disabled'} dissector '${d.name}'`);
          } catch (e) { toast(e.message); }
        };
        badges.appendChild(toggleBtn);
        if (!d.builtin) {
          const delBtn = el('button', 'btn btn-xs btn-danger-ghost', 'Unload');
          delBtn.type = 'button';
          delBtn.onclick = async () => {
            try {
              await api(`/api/dissectors/folder/${encodeURIComponent(d.id)}`, { method: 'DELETE' });
              await refreshDissectors();
              toast(`Unloaded dissector plugin '${d.id}'`);
            } catch (e) { toast(e.message); }
          };
          badges.appendChild(delBtn);
        }
        head.append(el('strong', '', d.name), badges);
        item.append(head, el('div', 'muted', d.description));
        box.appendChild(item);
      });
      const uninstalled = state.optionalDissectorPlugins.filter((p) => !p.installed);
      if (uninstalled.length) {
        const sep = el('div', 'helper-label mt-12 mb-8', 'Optional Loadable Dissector Plugins (not loaded into core)');
        box.appendChild(sep);
        uninstalled.forEach((p) => {
          const item = el('div', 'dissector-item');
          const head = el('div', 'dissector-item-head');
          const badges = el('div', 'btn-row wrap');
          if (p.category) badges.appendChild(el('span', 'badge', p.category));
          badges.appendChild(el('span', 'badge', `priority ${p.priority ?? '-'}`));
          const loadBtn = el('button', 'btn btn-xs btn-primary', 'Load Plugin');
          loadBtn.type = 'button';
          loadBtn.onclick = async () => {
            try {
              await api('/api/dissectors/plugins', { method: 'POST', body: { id: p.id } });
              await refreshDissectors();
              toast(`Loaded dissector plugin '${p.name}'`);
            } catch (e) { toast(e.message); }
          };
          badges.appendChild(loadBtn);
          head.append(el('strong', '', p.name), badges);
          item.append(head, el('div', 'muted', p.description));
          box.appendChild(item);
        });
      }
      if ($('dissector-protos-dir') && res.protos_dir) {
        $('dissector-protos-dir').textContent = res.protos_dir;
      }
      const sharkdOk = !!res.sharkd_available;
      if ($('dissector-sharkd-badge')) {
        $('dissector-sharkd-badge').textContent = sharkdOk ? 'Tier 2 sharkd: Ready' : 'Tier 2 sharkd: Missing';
        $('dissector-sharkd-badge').className = sharkdOk ? 'badge badge-ok' : 'badge badge-warn';
      }
      if ($('dissector-tier2-hint')) {
        const pCount = (res.proto_files || []).length;
        $('dissector-tier2-hint').textContent = sharkdOk
          ? `On-demand Tier 2 Wireshark (sharkd) enabled (${pCount} custom .proto file(s) loaded from protos/).`
          : 'sharkd not installed — Tier 1 fast Rust dissectors remain 100% active. Install tshark to enable Tier 2 Wireshark dissection.';
      }
      if ($('dt-deep-wireshark')) {
        $('dt-deep-wireshark').disabled = !sharkdOk;
        if (!sharkdOk) $('dt-deep-wireshark').checked = false;
      }
      $('custom-rules-editor').value = res.custom_rules_json || '{\n  "rules": []\n}';
      customRulesEditor.setErrorLine(null);
    } catch {}
  }

  async function refreshPcapFiles(selectName) {
    try {
      const res = await api('/api/pcap/files');
      if (res.recordings_dir) {
        $('pcap-rec-dir-hint').textContent = `Folder: ${res.recordings_dir}`;
      }
      updatePcapRecUI(res.recording);
      $('btn-pcap-load').disabled = !res.sharkd_available;
      $('btn-pcap-load').title = res.sharkd_available ? 'Load capture frames' : 'Requires Wireshark sharkd; recording does not';
      const sel = $('pcap-file-select');
      const prev = selectName || sel.value;
      sel.textContent = '';
      const def = el('option', '', 'Select capture file...');
      def.value = '';
      sel.appendChild(def);
      (res.files || []).forEach((f) => {
        const o = el('option', '', `${f.name} (${fmtBytes(f.size_bytes)})`);
        o.value = f.name;
        sel.appendChild(o);
      });
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      }
      const st = $('pcap-status');
      if (!res.sharkd_available) {
        st.textContent = 'Detailed capture inspection is unavailable: install Wireshark’s sharkd helper. Recording still works; open saved files in Wireshark.';
        st.className = 'status-banner warn';
      } else if (!(res.files || []).length) {
        st.textContent = `sharkd ready. Click "Start Recording" above to record live sessions into ${res.recordings_dir || res.captures_dir}, or drop .pcap files there.`;
        st.className = 'status-banner';
      } else {
        st.classList.add('hidden');
      }
    } catch {}
  }

  async function loadPcapFrames() {
    if ($('btn-pcap-load').disabled) return;
    const file = $('pcap-file-select').value;
    if (!file) { toast('Select a capture file first'); return; }
    const filter = $('pcap-filter').value.trim();
    const qs = new URLSearchParams({ file, limit: '200' });
    if (filter) qs.set('filter', filter);
    await withButtonLoading($('btn-pcap-load'), 'Loading...', async () => {
      try {
        const res = await api(`/api/pcap/frames?${qs.toString()}`);
        const tb = $('pcap-tbody');
        tb.textContent = '';
        (res.frames || []).forEach((fr) => {
          const c = fr.c || [];
          const tr = el('tr');
          const hl = state.pcapHighlights[String(fr.num)];
          if (hl && hl.color) tr.classList.add(`hl-${hl.color}`);
          if (state.selectedPcapFrame === fr.num) tr.classList.add('selected');
          tr.onclick = () => loadPcapFrameTree(fr.num);
          const tdInfo = el('td', 'cell-host', c[6] || '');
          if (hl && hl.reason) tdInfo.appendChild(el('span', 'hl-reason-badge', hl.reason));
          tr.append(
            el('td', 'num', fr.num),
            el('td', 'num', c[1] || ''),
            el('td', '', c[2] || ''),
            el('td', '', c[3] || ''),
            el('td', '', c[4] || ''),
            el('td', 'num', c[5] || ''),
            tdInfo
          );
          tb.appendChild(tr);
        });
        if (!(res.frames || []).length) {
          const tr = el('tr');
          const td = el('td', 'muted', 'No frames matched in this capture file.');
          td.colSpan = 7;
          tr.appendChild(td);
          tb.appendChild(tr);
        }
      } catch (e) { toast(e.message); }
    });
  }

  async function loadPcapFrameTree(num) {
    state.selectedPcapFrame = num;
    renderAiDrawerContext();
    try {
      const data = await api(`/api/pcap/frame/${num}`);
      const box = $('pcap-tree');
      box.textContent = '';
      renderSharkdNodes(box, data.tree || []);
    } catch (e) { toast(e.message); }
  }

  function renderSharkdNodes(parent, nodes) {
    nodes.forEach((n) => {
      if (n.n && n.n.length) {
        const det = document.createElement('details');
        det.open = false;
        det.appendChild(el('summary', 'tree-key', n.l || 'node'));
        const wrap = el('div', 'tree-node');
        renderSharkdNodes(wrap, n.n);
        det.appendChild(wrap);
        parent.appendChild(det);
      } else {
        parent.appendChild(el('div', 'tree-val', n.l || ''));
      }
    });
  }

  function showUpdateConfirmModal(res) {
    return new Promise((resolve) => {
      const existing = document.getElementById('update-confirm-modal');
      if (existing) existing.remove();
      const backdrop = el('div', 'modal-backdrop');
      backdrop.id = 'update-confirm-modal';
      const card = el('div', 'modal-card');
      card.style.maxWidth = '460px';
      card.appendChild(el('h2', 'modal-title', `Confirm Upgrade to v${res.latest_version}`));
      card.appendChild(el('p', 'subtle', `Upgrade ${state.brand?.app_name || 'Glasstap'} from v${res.current_version} to v${res.latest_version}? Verifies SHA-256 (and cosign signature when cosign is installed) before replacing the binary.`));
      const row = el('div', 'btn-row mt-12');
      row.style.justifyContent = 'flex-end';
      const cancelBtn = el('button', 'btn btn-sm', 'Cancel');
      cancelBtn.type = 'button';
      const okBtn = el('button', 'btn btn-sm btn-primary', `Install v${res.latest_version}`);
      okBtn.type = 'button';
      const done = (v) => { backdrop.remove(); resolve(v); };
      cancelBtn.onclick = () => done(false);
      okBtn.onclick = () => done(true);
      backdrop.addEventListener('click', (ev) => { if (ev.target === backdrop) done(false); });
      row.appendChild(cancelBtn);
      row.appendChild(okBtn);
      card.appendChild(row);
      backdrop.appendChild(card);
      document.body.appendChild(backdrop);
      okBtn.focus();
    });
  }

  function renderUpdateResult(res) {
    const box = $('about-update-status');
    box.textContent = '';
    const hasUpdate = res.status === 'update_available';
    $('tab-about-update-dot').classList.toggle('hidden', !hasUpdate);
    box.className = hasUpdate
      ? 'status-banner busy'
      : (res.status === 'up_to_date'
          ? 'status-banner ok'
          : (res.status === 'offline' || res.status === 'error' ? 'status-banner warn' : 'status-banner'));
    const label = hasUpdate
      ? `New version available: v${res.latest_version} (running v${res.current_version}). ${res.detail || ''}`
      : `${res.detail || res.status} (v${res.current_version})`;
    box.appendChild(el('span', 'status-banner-line', label));
    if (hasUpdate && !state.isContainerRuntime) {
      const upBtn = el('button', 'btn btn-xs btn-primary', `Upgrade to v${res.latest_version}`);
      upBtn.type = 'button';
      upBtn.onclick = async () => {
        const confirmed = await showUpdateConfirmModal(res);
        if (!confirmed) return;
        withButtonLoading(upBtn, 'Upgrading...', async () => {
        try {
          const out = await api('/api/update/apply', { method: 'POST', body: {} });
          box.className = 'status-banner ok multiline';
          box.textContent = '';
          const rawMsg = out.message || `Upgraded to v${out.version}.`;
          const lines = rawMsg.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          lines.push(`Restart the daemon (gtap restart) to load v${out.version}.`);
          lines.forEach((line) => box.appendChild(el('p', 'status-banner-line', line)));
          $('tab-about-update-dot').classList.add('hidden');
          toast(`Upgraded to v${out.version} (SHA-256 verified)`);
        } catch (e) {
          box.className = 'status-banner err';
          box.textContent = '';
          box.appendChild(el('span', 'status-banner-line', `Upgrade failed: ${e.message}`));
        }
      });
      };
      box.appendChild(upBtn);
    }
    if (res.release_url) {
      const a = el('a', 'btn btn-xs', 'View Release');
      a.href = res.release_url;
      a.target = '_blank';
      a.rel = 'noopener';
      box.appendChild(a);
    }
  }

  async function checkUpdateSilent() {
    try {
      const res = await api('/api/update/check');
      renderUpdateResult(res);
    } catch {}
  }

  function renderAbout(meta) {
    state.isContainerRuntime = Boolean(meta.runtime && meta.runtime.is_container);
    const b = meta.build;
    $('about-title').textContent = b.brand.app_name;
    $('about-tagline').textContent = b.brand.tagline;
    $('about-version-pill').textContent = `v${b.version}`;

    const dl = $('about-meta-grid');
    dl.textContent = '';
    const rawHash = String(b.git_hash || '');
    const shortHash = rawHash.length > 12 ? rawHash.slice(0, 12) : rawHash;
    const rows = [
      ['Version', `${b.version} (${shortHash})`, rawHash, false],
      ['Build Date', b.build_date, '', false],
      ['Runtime Context', meta.runtime ? `${meta.runtime.mode_label} (uid ${meta.runtime.uid})` : 'Host', '', false],
      ['Slug / CLI Alias', `${b.brand.slug} / ${b.brand.cli_alias}`, '', false],
      ['nftables Table', b.brand.nft_table, '', false],
      ['CA Organization', b.brand.ca_org, '', false],
      ['Config Dir', meta.paths.config_dir, meta.paths.config_dir, true],
      ['Creds Dir (0700)', meta.paths.creds_dir, meta.paths.creds_dir, true],
      ['Install Manifest', meta.paths.manifest_file, meta.paths.manifest_file, true],
      ['Cache Dir', meta.paths.cache_dir, meta.paths.cache_dir, true],
      ['Recordings Dir', meta.paths.recordings_dir || meta.paths.captures_dir, meta.paths.recordings_dir || meta.paths.captures_dir, true],
      ['Config File', meta.paths.config_file, meta.paths.config_file, true],
      ['Policy File', meta.paths.policy_file, meta.paths.policy_file, true],
      ['Rewrites File', meta.paths.rewrites_file, meta.paths.rewrites_file, true],
      ['Root CA Cert', meta.paths.ca_cert, meta.paths.ca_cert, true],
      ['Token File (0600)', meta.paths.token_file, meta.paths.token_file, true],
      ['Wireshark sharkd', meta.sharkd_available ? 'Available' : 'Not installed', '', false],
    ];
    rows.forEach(([k, v, title, isPath]) => {
      dl.appendChild(el('dt', '', k));
      const dd = el('dd', isPath ? 'kv-path' : '', v);
      if (title) dd.title = title;
      dl.appendChild(dd);
    });

    const cl = $('about-changelog');
    cl.textContent = '';
    const appendMd = (parent, text) => {
      const tokRe = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g;
      let last = 0;
      let m;
      while ((m = tokRe.exec(text)) !== null) {
        if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
        const tok = m[0];
        if (tok.startsWith('**')) parent.appendChild(el('strong', '', tok.slice(2, -2)));
        else if (tok.startsWith('`')) parent.appendChild(el('code', '', tok.slice(1, -1)));
        else if (tok.startsWith('[')) {
          const mid = tok.indexOf('](');
          parent.appendChild(el('span', '', tok.slice(1, mid)));
        }
        last = m.index + tok.length;
      }
      if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
    };
    let ul = null;
    (meta.changelog_md || '').split('\n').forEach((line) => {
      const t = line.trim();
      if (!t || t === '# Changelog') { ul = null; return; }
      if (t.startsWith('### ')) { ul = null; cl.appendChild(el('h3', '', t.slice(4))); }
      else if (t.startsWith('## ')) { ul = null; cl.appendChild(el('h2', '', t.slice(3))); }
      else if (t.startsWith('# ')) { ul = null; cl.appendChild(el('h1', '', t.slice(2))); }
      else if (t.startsWith('- ')) {
        if (!ul) { ul = el('ul'); cl.appendChild(ul); }
        const li = el('li');
        appendMd(li, t.slice(2));
        ul.appendChild(li);
      } else {
        ul = null;
        const p = el('p', 'muted');
        appendMd(p, t);
        cl.appendChild(p);
      }
    });
  }

  function switchControlSubtab(sub) {
    const valid = ['engine', 'network', 'ai', 'doctor'];
    const next = valid.includes(sub) ? sub : 'engine';
    state.controlSubtab = next;
    document.querySelectorAll('[data-control-subtab]').forEach((b) => {
      const isAct = b.dataset.controlSubtab === next;
      b.classList.toggle('active', isAct);
      if (b.getAttribute('role') === 'tab') b.setAttribute('aria-selected', isAct ? 'true' : 'false');
    });
    valid.forEach((k) => {
      const p = $(`control-subpanel-${k}`);
      if (p) p.classList.toggle('hidden', k !== next);
    });
    if (next === 'ai') refreshAiConfig();
    else refreshControlStatus();
  }

  function switchTab(name) {
    if (!VIEW_META[name]) name = 'live';
    hideTip(true);
    state.activeTab = name;
    setMobileSidebar(false);
    document.querySelectorAll('.tab-btn').forEach((b) => {
      const isAct = b.dataset.tab === name;
      b.classList.toggle('active', isAct);
      b.setAttribute('aria-selected', isAct ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${name}`));
    if ($('sb-control-subnav')) {
      $('sb-control-subnav').classList.toggle('hidden', name !== 'control');
    }
    const meta = VIEW_META[name];
    if (meta) {
      if ($('view-title')) $('view-title').textContent = meta.title;
      if ($('view-sub')) $('view-sub').textContent = meta.sub;
    }
    if (name === 'decisions') { refreshAiDecisions(); refreshSemanticRules(); }
    if (name === 'endpoints') refreshEndpoints();
    if (name === 'policy') switchPolicySubtab(state.policySubtab || 'access');
    if (name === 'rewrites') { refreshRewrites(); refreshRewriteTemplates(); }
    if (name === 'dissectors') refreshDissectors();
    if (name === 'pcap') refreshPcapFiles();
    if (name === 'vault') refreshVaultView();
    if (name === 'control') {
      switchControlSubtab(state.controlSubtab || 'engine');
      refreshControlStatus();
      refreshAiConfig();
    }
    renderAiDrawerContext();
  }

  async function refreshActiveView() {
    const t = state.activeTab;
    const tasks = [refreshStats(), refreshControlStatus()];
    if (t === 'live') tasks.push(refreshFlows());
    else if (t === 'endpoints') tasks.push(refreshEndpoints());
    else if (t === 'decisions') tasks.push(refreshAiDecisions(), refreshSemanticRules());
    else if (t === 'pcap') tasks.push(refreshPcapFiles());
    else if (t === 'policy') {
      const sub = state.policySubtab || 'access';
      if (sub === 'access') tasks.push(refreshPolicy());
      else if (sub === 'tls-bypass') tasks.push(refreshTlsBypassPanel());
      else tasks.push(refreshFingerprints());
    } else if (t === 'rewrites') tasks.push(refreshRewrites(), refreshRewriteTemplates());
    else if (t === 'dissectors') tasks.push(refreshDissectors());
    else if (t === 'vault') tasks.push(refreshVaultView());
    else if (t === 'control') tasks.push(refreshAiConfig());
    await Promise.allSettled(tasks);
  }

  function wireEvents() {
    $('auth-form').onsubmit = async (e) => {
      e.preventDefault();
      state.token = $('auth-token-input').value.trim();
      localStorage.setItem(TOKEN_KEY, state.token);
      await initAuthenticated();
    };

    if ($('theme-btn')) {
      $('theme-btn').onclick = () => applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    }

    document.querySelectorAll('.scale-btn[data-scale]').forEach((btn) => {
      btn.onclick = () => applyScale(btn.dataset.scale);
    });

    if ($('sidebar-collapse-btn')) {
      $('sidebar-collapse-btn').onclick = () => {
        hideTip(true);
        applySidebarCollapsed(!state.sidebarCollapsed);
      };
    }
    if ($('mobile-menu-btn')) {
      $('mobile-menu-btn').onclick = () => setMobileSidebar(!state.mobileNavOpen);
    }
    if ($('sidebar-close-btn')) {
      $('sidebar-close-btn').onclick = () => setMobileSidebar(false);
    }
    if ($('sidebar-backdrop')) {
      $('sidebar-backdrop').onclick = () => setMobileSidebar(false);
    }
    if ($('sb-status-pill')) {
      $('sb-status-pill').onclick = () => { switchTab('control'); switchControlSubtab('engine'); };
    }
    if ($('open-sec-modal')) {
      $('open-sec-modal').onclick = () => { setMobileSidebar(false); openSecurityPostureModal(); };
    }
    if ($('btn-global-refresh')) {
      $('btn-global-refresh').onclick = async () => {
        await refreshActiveView();
        toast('Refreshed live state', 'info');
      };
    }
    if ($('btn-mobile-refresh')) {
      $('btn-mobile-refresh').onclick = async () => {
        setMobileSidebar(false);
        await refreshActiveView();
        toast('Refreshed live state', 'info');
      };
    }
    if ($('btn-mobile-mask')) {
      $('btn-mobile-mask').onclick = () => {
        if ($('btn-mask-toggle')) $('btn-mask-toggle').click();
      };
    }

    // Control Center submodule switcher (both top segmented pills & sidebar sub-items)
    document.querySelectorAll('[data-control-subtab]').forEach((btn) => {
      btn.onclick = () => {
        if (state.activeTab !== 'control') switchTab('control');
        switchControlSubtab(btn.dataset.controlSubtab);
        setMobileSidebar(false);
      };
    });

    // Clickable status tiles inside Control Center -> Engine & Routing
    document.querySelectorAll('[data-jump-control]').forEach((btn) => {
      btn.onclick = () => {
        switchTab('control');
        switchControlSubtab(btn.dataset.jumpControl);
      };
    });
    document.querySelectorAll('[data-jump-tab]').forEach((btn) => {
      btn.onclick = () => switchTab(btn.dataset.jumpTab);
    });

    // Clickable KPI cards filter Live Traffic cleanly
    document.querySelectorAll('[data-kpi-filter]').forEach((card) => {
      card.onclick = () => {
        const f = card.dataset.kpiFilter;
        const vSel = $('flow-filter-verdict');
        const rwChk = $('flow-filter-rewritten');
        if (f === 'all') {
          if (vSel) vSel.value = '';
          if (rwChk) rwChk.checked = false;
        } else if (f === 'REWRITTEN') {
          if (rwChk) rwChk.checked = !rwChk.checked;
        } else if (vSel) {
          vSel.value = vSel.value === f ? '' : f;
        }
        syncKpiFilterActive();
        refreshFlows();
      };
    });

    // Global keyboard shortcuts (1-9 views, r refresh, j AI drawer, Esc dismiss)
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        if ($('modal-backdrop') && !$('modal-backdrop').classList.contains('hidden')) {
          closeModal();
          return;
        }
        if (state.mobileNavOpen) {
          setMobileSidebar(false);
          return;
        }
        if (state.aiDrawerOpen) {
          closeAiDrawer();
          return;
        }
        return;
      }
      if (ev.target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(ev.target.tagName)) return;
      if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
      const hitTab = Object.entries(VIEW_META).find(([, v]) => v.key === ev.key);
      if (hitTab) {
        ev.preventDefault();
        switchTab(hitTab[0]);
        return;
      }
      if (ev.key === 'r') {
        ev.preventDefault();
        refreshActiveView();
        toast('Refreshed live state', 'info');
        return;
      }
      if (ev.key === 'j') {
        ev.preventDefault();
        toggleAiDrawer();
        return;
      }
      if (ev.key === '[') {
        ev.preventDefault();
        hideTip(true);
        applySidebarCollapsed(!state.sidebarCollapsed);
      }
    });

    document.querySelectorAll('.copy-path-btn').forEach((btn) => {
      btn.onclick = () => {
        const target = $(btn.dataset.copyTarget);
        if (target) copyText(target.textContent.trim(), 'Copied to clipboard');
      };
    });

    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.onclick = () => switchTab(b.dataset.tab);
    });

    document.querySelectorAll('#insp-subtabs .subtab-btn').forEach((b) => {
      b.onclick = () => {
        state.activeSubtab = b.dataset.subtab;
        document.querySelectorAll('#insp-subtabs .subtab-btn').forEach((x) => x.classList.toggle('active', x === b));
        renderInspector();
      };
    });

    document.querySelectorAll('#flows-table th[data-sort]').forEach((th) => {
      th.onclick = () => {
        const k = th.dataset.sort;
        state.flowSort.dir = state.flowSort.key === k ? -state.flowSort.dir : -1;
        state.flowSort.key = k;
        renderFlowsTable();
      };
    });

    document.querySelectorAll('#endpoints-table th[data-sort]').forEach((th) => {
      th.onclick = () => {
        const k = th.dataset.sort;
        state.epSort.dir = state.epSort.key === k ? -state.epSort.dir : -1;
        state.epSort.key = k;
        renderEndpointsTable();
      };
    });

    document.querySelectorAll('#rewrites-table th[data-sort]').forEach((th) => {
      th.onclick = () => {
        const k = th.dataset.sort;
        state.rewriteSort.dir = state.rewriteSort.key === k ? -state.rewriteSort.dir : 1;
        state.rewriteSort.key = k;
        renderRewritesTable();
      };
    });

    let searchTimer;
    $('flow-search').oninput = () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { refreshFlows(); renderInspector(); }, 180);
    };
    if ($('flow-filter-host')) {
      $('flow-filter-host').oninput = () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => refreshFlows(), 180);
      };
    }
    if ($('btn-ai-drawer-toggle')) $('btn-ai-drawer-toggle').onclick = toggleAiDrawer;
    if ($('btn-live-open-analyst')) $('btn-live-open-analyst').onclick = openAiDrawer;
    if ($('btn-pcap-open-analyst')) $('btn-pcap-open-analyst').onclick = openAiDrawer;
    if ($('btn-ai-drawer-close')) $('btn-ai-drawer-close').onclick = closeAiDrawer;
    if ($('btn-ai-drawer-clear')) {
      $('btn-ai-drawer-clear').onclick = () => {
        state.aiChatHistory = [];
        state.aiChatMessages = [];
        renderAiChatMessages();
      };
    }
    if ($('btn-ai-drawer-send')) $('btn-ai-drawer-send').onclick = () => sendAiChatMessage();
    if ($('ai-drawer-input')) {
      $('ai-drawer-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
          e.preventDefault();
          sendAiChatMessage();
        }
      });
    }
    if ($('btn-flow-highlighted-only')) {
      $('btn-flow-highlighted-only').onclick = () => {
        state.highlightedOnly = !state.highlightedOnly;
        renderActiveFilterStrip();
        renderFlowsTable();
      };
    }
    if ($('btn-flow-clear-highlights')) {
      $('btn-flow-clear-highlights').onclick = () => {
        state.aiHighlights = {};
        state.highlightedOnly = false;
        renderActiveFilterStrip();
        renderFlowsTable();
      };
    }
    if ($('btn-pcap-clear-highlights')) {
      $('btn-pcap-clear-highlights').onclick = () => {
        state.pcapHighlights = {};
        $('btn-pcap-clear-highlights').classList.add('hidden');
        if ($('pcap-file-select') && $('pcap-file-select').value) loadPcapFrames();
      };
    }
    if ($('btn-sem-rule-new')) $('btn-sem-rule-new').onclick = () => openSemanticRuleModal(null);
    if ($('btn-sem-rules-refresh')) $('btn-sem-rules-refresh').onclick = refreshSemanticRules;
    if ($('btn-sem-preset-add')) {
      $('btn-sem-preset-add').onclick = () => {
        const id = $('sem-preset-select') && $('sem-preset-select').value;
        const preset = (state.semanticPresets || []).find((p) => p.id === id);
        if (!preset) { toast('Select a curated semantic rule preset first'); return; }
        const copy = JSON.parse(JSON.stringify(preset));
        copy.id = '';
        copy.enabled = true;
        copy.is_preset = false;
        openSemanticRuleModal(copy);
        $('sem-preset-select').value = '';
      };
    }
    document.querySelectorAll('[data-policy-subtab]').forEach((btn) => {
      btn.onclick = () => switchPolicySubtab(btn.dataset.policySubtab);
    });
    if ($('btn-tls-bypass-refresh')) $('btn-tls-bypass-refresh').onclick = refreshTlsBypassPanel;
    if ($('btn-tls-bypass-add')) {
      $('btn-tls-bypass-add').onclick = async () => {
        const host = ($('tls-bypass-add-input') && $('tls-bypass-add-input').value.trim()) || '';
        if (!host) { toast('Enter a hostname or wildcard pattern first'); return; }
        try {
          const cur = await api('/api/control/settings');
          const list = Array.isArray(cur.ignore_hosts) ? [...cur.ignore_hosts] : [];
          if (!list.includes(host)) list.push(host);
          await api('/api/control/settings', { method: 'POST', body: { ignore_hosts: list } });
          $('tls-bypass-add-input').value = '';
          await Promise.all([refreshTlsBypassPanel(), refreshControlStatus()]);
          toast(`Added '${host}' to TLS bypass`);
        } catch (e) { toast(e.message); }
      };
    }
    if ($('btn-tls-clear-session')) {
      $('btn-tls-clear-session').onclick = async () => {
        try {
          await api('/api/control/settings', { method: 'POST', body: { clear_session_passthrough: true } });
          await Promise.all([refreshTlsBypassPanel(), refreshControlStatus()]);
          toast('Cleared session auto-passthrough cache');
        } catch (e) { toast(e.message); }
      };
    }
    if ($('btn-fp-new')) $('btn-fp-new').onclick = () => openFingerprintModal(null);
    if ($('btn-dlp-new')) $('btn-dlp-new').onclick = () => openDlpDetectorModal(null);
    if ($('btn-fp-refresh')) $('btn-fp-refresh').onclick = refreshFingerprints;
    if ($('btn-fp-preset-add')) {
      $('btn-fp-preset-add').onclick = () => {
        const id = $('fp-preset-select') && $('fp-preset-select').value;
        const preset = (state.fingerprintPresets || []).find((p) => p.id === id);
        if (!preset) { toast('Select a fingerprint preset first'); return; }
        const copy = Object.assign({}, preset, { id: '', enabled: true });
        openFingerprintModal(copy);
        $('fp-preset-select').value = '';
      };
    }
    if ($('btn-rewrite-template-add')) {
      $('btn-rewrite-template-add').onclick = () => {
        const id = $('rewrite-template-select') && $('rewrite-template-select').value;
        const tpl = (state.rewriteTemplates || []).find((t) => t.id === id);
        if (!tpl) { toast('Select a Match & Act template first'); return; }
        const copy = Object.assign({}, tpl, { id: '', enabled: false, is_template: false });
        openRewriteModal(copy, true);
        $('rewrite-template-select').value = '';
      };
    }
    if ($('btn-global-ai')) {
      $('btn-global-ai').onclick = () => {
        const f = state.selectedFlow;
        openGlobalAiAssistantModal('', f ? f.host : '', f ? f.process : '');
      };
    }
    if ($('btn-rewrite-ai-topic')) {
      $('btn-rewrite-ai-topic').onclick = () => openGlobalAiAssistantModal();
    }
    if ($('btn-live-ai-query')) {
      $('btn-live-ai-query').onclick = runLiveAiQuery;
    }
    if ($('live-ai-query-input')) {
      $('live-ai-query-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
          e.preventDefault();
          runLiveAiQuery();
        }
      });
    }
    if ($('btn-live-ai-query-clear')) {
      $('btn-live-ai-query-clear').onclick = clearLiveAiQuery;
    }
    if ($('btn-pcap-ai-query')) {
      $('btn-pcap-ai-query').onclick = runPcapAiQuery;
    }
    if ($('pcap-ai-query-input')) {
      $('pcap-ai-query-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
          e.preventDefault();
          runPcapAiQuery();
        }
      });
    }
    if ($('btn-pcap-ai-query-clear')) {
      $('btn-pcap-ai-query-clear').onclick = clearPcapAiQuery;
    }
    window.addEventListener('hashchange', applyUrlHashState);

    $('flow-filter-process').onchange = refreshFlows;
    $('flow-filter-verdict').onchange = () => { syncKpiFilterActive(); refreshFlows(); };
    $('flow-filter-rewritten').onchange = () => { syncKpiFilterActive(); refreshFlows(); };
    if ($('flow-filter-vault-tainted')) {
      $('flow-filter-vault-tainted').onchange = () => renderFlowsTable();
    }
    if ($('btn-vault-refresh')) {
      $('btn-vault-refresh').onclick = () => refreshVaultView();
    }
    if ($('btn-vault-picker-roots')) {
      $('btn-vault-picker-roots').onclick = () => loadVaultPickerRoots();
    }
    if ($('btn-vault-picker-up')) {
      $('btn-vault-picker-up').onclick = () => navigateVaultPickerUp();
    }
    if ($('btn-vault-picker-expand')) {
      $('btn-vault-picker-expand').onclick = () => toggleVaultPickerExpand();
    }
    if ($('vault-picker-filter')) {
      $('vault-picker-filter').oninput = (e) => {
        vaultUiState.pickerFilter = String(e.target.value || '');
        renderVaultPickerItems(vaultUiState.pickerItems);
      };
    }
    if ($('btn-vault-protect-apply')) {
      $('btn-vault-protect-apply').onclick = () => submitVaultProtectByUid();
    }
    if ($('btn-vault-open-console')) {
      $('btn-vault-open-console').onclick = () => openVaultApprovalConsole();
    }
    startVaultLivePoller();
    if ($('vault-audit-search')) {
      $('vault-audit-search').oninput = () => renderVaultAuditTable();
    }
    if ($('vault-audit-outcome')) {
      $('vault-audit-outcome').onchange = () => renderVaultAuditTable();
    }
    $('btn-flow-refresh').onclick = refreshFlows;
    $('btn-flow-pause').onclick = () => {
      state.paused = !state.paused;
      $('btn-flow-pause').textContent = state.paused ? 'Resume' : 'Pause';
      $('btn-flow-pause').classList.toggle('btn-warn', state.paused);
    };
    $('btn-flow-clear').onclick = async () => {
      await api('/api/flows/clear', { method: 'POST' });
      state.flows = [];
      state.selectedFlowId = null;
      state.selectedFlow = null;
      $('inspector-content').classList.add('hidden');
      $('inspector-empty').classList.remove('hidden');
      renderFlowsTable();
      refreshStats();
      toast('In-memory flow buffer cleared');
    };

    if ($('btn-insp-ai-workbench')) {
      $('btn-insp-ai-workbench').onclick = () => {
        const f = state.selectedFlow;
        if (!f) return;
        state.flowAiOpen = !state.flowAiOpen;
        renderFlowAiWorkbench(f);
      };
    }
    $('btn-insp-curl').onclick = () => { if (state.selectedFlow) copyText(buildCurl(state.selectedFlow), 'cURL copied'); };
    $('btn-insp-allow').onclick = () => {
      const f = state.selectedFlow;
      if (f) openPolicyPreview(resolvePolicyTargetService(f.rule_name, f.process), f.host, 'allow', f.process, f.dst_ip);
    };
    $('btn-insp-block').onclick = () => {
      const f = state.selectedFlow;
      if (f) openPolicyPreview(resolvePolicyTargetService(f.rule_name, f.process), f.host, 'block', f.process, f.dst_ip);
    };
    $('btn-insp-block-path').onclick = () => {
      const f = state.selectedFlow;
      if (f) openPolicyPreview(resolvePolicyTargetService(f.rule_name, f.process), f.host, 'block_path', f.process, f.dst_ip, f.path);
    };
    if ($('btn-insp-sinkhole')) {
      $('btn-insp-sinkhole').onclick = () => {
        const f = state.selectedFlow;
        if (f) openPolicyPreview(resolvePolicyTargetService(f.rule_name, f.process), f.host, 'sinkhole', f.process, f.dst_ip);
      };
    }
    if ($('btn-insp-ai-analyze')) {
      $('btn-insp-ai-analyze').onclick = async () => withButtonLoading($('btn-insp-ai-analyze'), 'Queueing...', async () => {
        const f = state.selectedFlow;
        if (!f) return;
        try {
          const res = await api('/api/ai/decision/enqueue', { method: 'POST', body: { flow_id: f.id } });
          if (res.item) upsertAiDecisionLocal(res.item);
          toast(`Queued ${f.id} for non-blocking AI Decision (see AI Decisions tab)`);
        } catch (e) {
          toast(`AI Queue Error: ${e.message}`);
        }
      });
    }
    if ($('btn-insp-ai-rewrite')) {
      $('btn-insp-ai-rewrite').onclick = () => {
        const f = state.selectedFlow;
        if (!f) return;
        openRewriteModal({
          id: '',
          name: `AI Rule for ${f.host}`,
          description: '',
          enabled: true,
          is_template: false,
          direction: state.activeSubtab === 'response' ? 'response' : 'request',
          part: 'body',
          match_type: 'plain',
          pattern: '',
          replacement: '',
          case_sensitive: true,
          max_replacements: 0,
          process: f.process || '',
          host: f.host || '',
          path: f.path || '',
        }, false, { flowId: f.id, sample: (state.activeSubtab === 'response' ? f.resp_body_preview : f.req_body_preview) || '' });
      };
    }
    if ($('btn-ai-dec-refresh')) $('btn-ai-dec-refresh').onclick = refreshAiDecisions;
    if ($('btn-ai-dec-clear')) {
      $('btn-ai-dec-clear').onclick = async () => {
        try {
          await api('/api/ai/decisions', { method: 'DELETE' });
          state.aiDecisions = [];
          renderAiDecisionsTable();
          toast('Cleared AI Decisions queue');
        } catch (e) { toast(e.message); }
      };
    }
    if ($('btn-insp-ignore-sni')) {
      $('btn-insp-ignore-sni').onclick = async () => withButtonLoading($('btn-insp-ignore-sni'), 'Adding...', async () => {
        const f = state.selectedFlow;
        if (!f || !f.host) return;
        try {
          await addHostToTlsPassthrough(f.host);
        } catch (e) {
          toast(`Error: ${e.message}`);
        }
      });
    }
    $('btn-insp-pin').onclick = async () => {
      const f = state.selectedFlow;
      if (!f) return;
      const res = await api(`/api/flows/${encodeURIComponent(f.id)}/pin`, { method: 'POST', body: { pinned: !f.pinned } });
      f.pinned = res.pinned;
      renderInspector();
      refreshFlows();
      toast(f.pinned ? 'Flow pinned & archived' : 'Flow unpinned');
    };

    $('btn-mask-toggle').onclick = async () => {
      const next = !state.maskSecrets;
      await api('/api/control/settings', { method: 'POST', body: { mask_secrets: next } });
      state.maskSecrets = next;
      updateMaskButton();
      refreshFlows();
      if (state.selectedFlowId) selectFlow(state.selectedFlowId);
    };

    $('select-logging-mode').onchange = async (e) => {
      await api('/api/control/settings', { method: 'POST', body: { logging_mode: e.target.value } });
      toast(`Logging mode set to ${e.target.value}`);
      refreshControlStatus();
    };

    $('btn-proxy-toggle').onclick = async () => withButtonLoading($('btn-proxy-toggle'), 'Updating...', async () => {
      const ep = state.proxyRunning ? '/api/control/proxy/stop' : '/api/control/proxy/start';
      try {
        await api(ep, { method: 'POST' });
        await refreshControlStatus();
        toast(state.proxyRunning ? 'Proxy started' : 'Proxy stopped');
      } catch (e) { toast(e.message); }
    });

    $('ep-search').oninput = renderEndpointsTable;
    $('btn-ep-refresh').onclick = refreshEndpoints;

    if ($('btn-policy-fixture-apply')) {
      $('btn-policy-fixture-apply').onclick = async () => {
        let fid = $('policy-fixture-select') && $('policy-fixture-select').value;
        if (!fid) { toast('Select an Egress Template first'); return; }
        if (fid.startsWith('plugin:')) {
          const pid = fid.slice('plugin:'.length);
          try {
            await api('/api/policy/fixtures/import', { method: 'POST', body: { id: pid } });
            await refreshEgressTemplates();
            fid = pid;
            if ($('policy-fixture-select')) $('policy-fixture-select').value = pid;
            toast(`Loaded template plugin '${pid}'`);
          } catch (e) { toast(e.message); return; }
        }
        openTelemetryFixtureModal(fid);
      };
    }
    if ($('btn-policy-template-new')) {
      $('btn-policy-template-new').onclick = () => openEgressTemplateModal(null);
    }
    if ($('btn-dissector-new')) {
      $('btn-dissector-new').onclick = () => openDissectorFolderModal();
    }
    if ($('btn-policy-quick-rule')) {
      $('btn-policy-quick-rule').onclick = () => openPolicyPreview('global', 'metrics.example.org', 'block', '', null, '');
    }
    $('btn-policy-validate').onclick = async () => withButtonLoading($('btn-policy-validate'), 'Validating...', async () => {
      const res = await api('/api/policy/validate', { method: 'POST', body: { yaml: $('policy-editor').value } });
      const b = $('policy-status');
      if (res.valid) {
        policyEditor.setErrorLine(null);
        b.className = 'status-banner ok';
        b.textContent = 'YAML and policy schema valid.';
      } else {
        showEditorErrorBanner(b, `Errors: ${(res.errors || []).join('; ')}`, policyEditor);
      }
    });
    $('btn-policy-save').onclick = async () => withButtonLoading($('btn-policy-save'), 'Saving...', async () => {
      const b = $('policy-status');
      try {
        const res = await api('/api/policy', { method: 'PUT', body: { yaml: $('policy-editor').value } });
        policyEditor.setErrorLine(null);
        b.className = 'status-banner ok';
        b.textContent = `Policy saved & live-reloaded${res.backup ? ` (backup: ${res.backup})` : ''}.`;
      } catch (e) {
        showEditorErrorBanner(b, e.message, policyEditor);
      }
    });
    $('policy-test-form').onsubmit = async (e) => {
      e.preventDefault();
      const res = await api('/api/policy/test', {
        method: 'POST',
        body: {
          process: $('pt-process').value.trim() || null,
          host: $('pt-host').value.trim(),
          sni: $('pt-sni').value.trim() || null,
          path: $('pt-path').value.trim() || null,
        },
      });
      const box = $('policy-test-result');
      box.textContent = '';
      box.classList.remove('hidden');
      box.appendChild(verdictBadge(res.verdict));
      box.appendChild(el('span', 'muted', `  rule: ${res.rule_name}`));
      box.appendChild(el('div', 'mt-8', res.reason));
    };
    $('btn-violations-refresh').onclick = refreshPolicy;

    $('btn-rewrite-new').onclick = () => openRewriteModal(null, false);
    if ($('btn-rewrite-new-block')) {
      $('btn-rewrite-new-block').onclick = () => openRewriteModal({
        id: '',
        name: '',
        description: '',
        enabled: true,
        is_template: false,
        action: 'block',
        direction: 'both',
        part: 'any',
        match_type: 'plain',
        pattern: '',
        replacement: '',
        case_sensitive: true,
        max_replacements: 0,
        process: '',
        host: '',
        path: '',
      }, false);
    }
    $('btn-rewrite-refresh').onclick = refreshRewrites;
    $('btn-hits-clear').onclick = async () => {
      await api('/api/rewrites/hits', { method: 'DELETE' });
      refreshRewrites();
    };

    $('btn-custom-rules-save').onclick = async () => withButtonLoading($('btn-custom-rules-save'), 'Saving...', async () => {
      const b = $('custom-rules-status');
      try {
        await api('/api/dissectors/custom', { method: 'PUT', body: { json: $('custom-rules-editor').value } });
        customRulesEditor.setErrorLine(null);
        b.className = 'status-banner ok';
        b.textContent = 'Custom dissector rules saved.';
      } catch (e) {
        showEditorErrorBanner(b, e.message, customRulesEditor);
      }
    });
    $('dissector-test-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const hostVal = $('dt-host').value.trim() || $('dt-host').placeholder;
        const pathVal = $('dt-path').value.trim() || $('dt-path').placeholder;
        const ctVal = $('dt-ct').value.trim() || $('dt-ct').placeholder;
        const payloadVal = $('dt-payload').value || $('dt-payload').placeholder;
        const deepWs = Boolean($('dt-deep-wireshark') && $('dt-deep-wireshark').checked);
        const res = await api('/api/dissectors/test', {
          method: 'POST',
          body: {
            host: hostVal,
            path: pathVal,
            content_type: ctVal,
            input_format: $('dt-format').value,
            payload: payloadVal,
            deep_wireshark: deepWs,
          },
        });
        const out = $('dissector-test-out');
        out.textContent = '';
        out.classList.remove('hidden');
        const tier2 = res.tier2_wireshark || null;
        const tier1Copy = Object.assign({}, res);
        delete tier1Copy.tier2_wireshark;
        out.appendChild(renderLinedCodeBlock(JSON.stringify(tier1Copy, null, 2), '', {
          title: `Tier 1 Dissection Result (${res.dissector || 'generic'})`,
          contentType: 'application/json',
        }));
        if (tier2) {
          const t2Box = el('div', 'mt-12');
          renderTier2WiresharkTree(t2Box, tier2);
          out.appendChild(t2Box);
        }
      } catch (err) { toast(err.message); }
    };

    // PCAP Recording & Frame Loading
    $('btn-pcap-rec-start').onclick = async () => withButtonLoading($('btn-pcap-rec-start'), 'Starting...', async () => {
      try {
        const label = $('pcap-rec-label').value.trim() || null;
        const res = await api('/api/pcap/recording/start', { method: 'POST', body: { label } });
        updatePcapRecUI(res.recording);
        toast(`Recording started: ${res.recording.file}`);
      } catch (e) { toast(e.message); }
    });
    $('btn-pcap-rec-stop').onclick = async () => withButtonLoading($('btn-pcap-rec-stop'), 'Stopping...', async () => {
      try {
        const res = await api('/api/pcap/recording/stop', { method: 'POST' });
        updatePcapRecUI(res.recording);
        const rel = res.recording && res.recording.rel_path;
        await refreshPcapFiles(rel);
        toast(`Recording saved: ${res.recording.file || 'done'} (${res.recording.packet_count || 0} pkts)`);
        if (rel && res.recording.packet_count > 0 && !$('btn-pcap-load').disabled) {
          loadPcapFrames();
        }
      } catch (e) { toast(e.message); }
    });
    $('btn-pcap-refresh').onclick = () => refreshPcapFiles();
    $('btn-pcap-load').onclick = loadPcapFrames;

    // Control Center Actions with Loading Spinners
    $('cc-proxy-start').onclick = async () => withButtonLoading($('cc-proxy-start'), 'Starting...', async () => {
      try { await api('/api/control/proxy/start', { method: 'POST' }); await refreshControlStatus(); toast('Proxy started'); } catch (e) { toast(e.message); }
    });
    $('cc-proxy-stop').onclick = async () => withButtonLoading($('cc-proxy-stop'), 'Stopping...', async () => {
      try { await api('/api/control/proxy/stop', { method: 'POST' }); await refreshControlStatus(); toast('Proxy stopped'); } catch (e) { toast(e.message); }
    });
    $('cc-proxy-restart').onclick = async () => withButtonLoading($('cc-proxy-restart'), 'Restarting...', async () => {
      try { await api('/api/control/proxy/restart', { method: 'POST' }); await refreshControlStatus(); toast('Proxy restarted'); } catch (e) { toast(e.message); }
    });
    $('cc-download-ca').onclick = async () => {
      const res = await fetch('/api/ca/cert', { headers: { Authorization: `Bearer ${state.token}` } });
      if (!res.ok) { toast('Failed to download CA'); return; }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${state.brand.slug || 'glasstap'}-ca.crt`;
      a.click();
      URL.revokeObjectURL(url);
    };

    document.querySelectorAll('[data-route-mode]').forEach((btn) => {
      btn.onclick = async () => withButtonLoading(btn, 'Applying...', async () => {
        const raw = btn.dataset.routeMode;
        const mode = raw === 'transparent-containers' ? 'transparent' : raw;
        const containers = raw === 'transparent-containers';
        const msgEl = $('cc-route-msg');
        setBannerBusy(msgEl, mode === 'transparent' || mode === 'portal' ? 'Applying routing change (waiting for Polkit if prompted)...' : 'Switching routing mode...');
        try {
          const res = await api('/api/control/routing', { method: 'POST', body: { mode, containers } });
          msgEl.className = 'status-banner ok mt-12';
          msgEl.textContent = res.detail || `Switched routing mode to ${raw}.`;
          await refreshControlStatus();
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
          await refreshControlStatus();
        }
      });
    });

    const handleDnsAction = async (btn, action, busyMsg) => withButtonLoading(btn, 'Working...', async () => {
      const msgEl = $('cc-dns-msg');
      if (action === 'start' || action === 'stop') {
        state.dnsPassRevealed = false;
        state.dnsPasswordCache = null;
      }
      setBannerBusy(msgEl, busyMsg);
      try {
        const res = await api('/api/control/dns', {
          method: 'POST',
          body: {
            action,
            provider: $('cc-dns-provider').value,
            route_host: $('cc-dns-route').checked,
          },
        });
        await refreshControlStatus();
        msgEl.className = 'status-banner ok mt-12';
        msgEl.textContent = res.message || (res.dns && res.dns.detail) || 'DNS updated.';
      } catch (e) {
        await refreshControlStatus();
        msgEl.className = 'status-banner err mt-12';
        msgEl.textContent = e.message;
      }
    });
    $('cc-dns-start').onclick = () => handleDnsAction($('cc-dns-start'), 'start', 'Pulling/starting DNS sidecar container and applying resolvectl (may take a moment)...');
    $('cc-dns-stop').onclick = () => handleDnsAction($('cc-dns-stop'), 'stop', 'Stopping DNS sidecar and reverting host DNS...');
    $('cc-dns-revert').onclick = () => handleDnsAction($('cc-dns-revert'), 'revert', 'Reverting host DNS to DHCP defaults (waiting for Polkit if prompted)...');
    $('cc-dns-provider').onchange = () => syncDnsControls();
    $('cc-dns-pass-toggle').onclick = async () => {
      if (state.dnsPassRevealed) {
        state.dnsPassRevealed = false;
        syncDnsControls();
        return;
      }
      try {
        const res = await api('/api/control/dns/creds');
        if (!res.password) { toast('No active Pi-hole password found'); return; }
        state.dnsPasswordCache = res.password;
        state.dnsPassRevealed = true;
        syncDnsControls();
      } catch (e) { toast(e.message); }
    };
    $('cc-dns-pass-copy').onclick = async () => {
      try {
        const res = await api('/api/control/dns/creds');
        if (!res.password) { toast('No active Pi-hole password found'); return; }
        state.dnsPasswordCache = res.password;
        await copyText(res.password, 'Pi-hole admin password copied');
      } catch (e) { toast(e.message); }
    };

    const handleCaAction = async (btn, action, busyMsg) => withButtonLoading(btn, 'Working...', async () => {
      const msgEl = $('cc-ca-msg');
      setBannerBusy(msgEl, busyMsg);
      try {
        const provisionTools = action === 'install' && Boolean($('cc-ca-provision')?.checked);
        const res = await api('/api/control/ca', {
          method: 'POST',
          body: { action, provision_tools: provisionTools },
        });
        const hasWarn = String(res.message || '').includes('Warning:');
        msgEl.className = hasWarn ? 'status-banner warn mt-12' : 'status-banner ok mt-12';
        msgEl.style.whiteSpace = 'pre-line';
        msgEl.textContent = `${res.message}${res.elevated_via ? `\n(via ${res.elevated_via})` : ''}`;
        if (res.ca_trust) renderCaTrustStatus(res.ca_trust, null);
        await refreshControlStatus();
      } catch (e) {
        msgEl.className = 'status-banner err mt-12';
        msgEl.textContent = e.message;
      }
    });
    $('cc-ca-install').onclick = () => handleCaAction($('cc-ca-install'), 'install', 'Installing Root CA into OS + browser NSS stores (waiting for Polkit if prompted)...');
    $('cc-ca-uninstall').onclick = () => handleCaAction($('cc-ca-uninstall'), 'uninstall', 'Removing Root CA from OS + browser NSS stores (waiting for Polkit if prompted)...');

    function renderDoctorReport(rep, prefixText) {
      const box = $('cc-doctor-list');
      const msgEl = $('cc-doctor-msg');
      msgEl.className = rep.summary.fail > 0 ? 'status-banner err mt-12' : 'status-banner ok mt-12';
      const base = `Doctor: ${rep.summary.pass} pass · ${rep.summary.warn} warn · ${rep.summary.fail} fail · ${rep.summary.info} info (${rep.runtime.mode_label})`;
      msgEl.textContent = prefixText ? `${prefixText} — ${base}` : base;
      box.textContent = '';
      const tbl = el('table', 'data-table');
      const tb = el('tbody');
      (rep.checks || []).forEach((c) => {
        const tr = el('tr');
        const tdS = el('td');
        const cls = c.status === 'pass' ? 'badge badge-ok' : c.status === 'fail' ? 'badge badge-danger' : c.status === 'warn' ? 'badge badge-warn' : 'badge badge-primary';
        tdS.appendChild(el('span', cls, c.status.toUpperCase()));
        const tdD = el('td');
        tdD.appendChild(el('div', '', c.detail));
        if (c.remediation) tdD.appendChild(el('div', 'muted', `Fix: ${c.remediation}`));
        tr.append(tdS, el('td', '', c.name), tdD);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      box.appendChild(tbl);
    }

    async function runDoctorUi(btn, withProbe) {
      await withButtonLoading(btn, withProbe ? 'Probing...' : 'Scanning...', async () => {
        const msgEl = $('cc-doctor-msg');
        setBannerBusy(msgEl, withProbe ? 'Running System Doctor + live AI probes...' : 'Running System Doctor diagnostics...');
        try {
          const rep = await api(withProbe ? '/api/doctor?probe=1' : '/api/doctor');
          renderDoctorReport(rep);
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }
    $('cc-run-doctor').onclick = () => runDoctorUi($('cc-run-doctor'), false);
    if ($('cc-run-doctor-probe')) {
      $('cc-run-doctor-probe').onclick = () => runDoctorUi($('cc-run-doctor-probe'), true);
    }
    if ($('cc-doctor-fix')) {
      $('cc-doctor-fix').onclick = async () => withButtonLoading($('cc-doctor-fix'), 'Fixing...', async () => {
        const msgEl = $('cc-doctor-msg');
        setBannerBusy(msgEl, 'Pruning stale manifest.json records for externally removed items...');
        try {
          const res = await api('/api/doctor/fix', { method: 'POST', body: {} });
          const count = Array.isArray(res.pruned) ? res.pruned.length : 0;
          const prefix = count > 0
            ? `Dropped ${count} stale manifest record(s)`
            : 'Manifest already matches the host';
          if (res.report) renderDoctorReport(res.report, prefix);
          await refreshControlStatus();
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }

    $('cc-rollback').onclick = async () => withButtonLoading($('cc-rollback'), 'Rolling back...', async () => {
      const msgEl = $('cc-doctor-msg');
      setBannerBusy(msgEl, 'Rolling back active runtime alterations...');
      try {
        const res = await api('/api/control/rollback', { method: 'POST', body: { include_ca: false } });
        msgEl.className = 'status-banner ok mt-12';
        msgEl.textContent = `${res.message}${res.elevated_via ? ` (via ${res.elevated_via})` : ''}`;
        await refreshControlStatus();
      } catch (e) {
        msgEl.className = 'status-banner err mt-12';
        msgEl.textContent = e.message;
      }
    });

    $('cc-clean-cache').onclick = async () => withButtonLoading($('cc-clean-cache'), 'Cleaning...', async () => {
      try {
        const res = await api('/api/cache/clean', { method: 'POST', body: { include_dns: false } });
        toast(`Cache cleaned (freed ${fmtBytes(res.freed_bytes)}). Config & creds untouched.`);
        await refreshControlStatus();
      } catch (e) { toast(e.message); }
    });

    $('cc-save-settings').onclick = async () => withButtonLoading($('cc-save-settings'), 'Saving...', async () => {
      const msgEl = $('cc-settings-msg');
      try {
        const hosts = $('cc-ignore-hosts').value.split('\n').map((s) => s.trim()).filter(Boolean);
        const res = await api('/api/control/settings', {
          method: 'POST',
          body: {
            logging_mode: $('cc-logging-mode').value,
            ring_buffer_size: Number($('cc-ring-size').value) || 500,
            ignore_hosts: hosts,
          },
        });
        msgEl.className = 'status-banner ok mt-12';
        const cfgPath = res.config_file || $('control-config-file-path')?.textContent || 'config.yaml';
        msgEl.textContent = `Settings saved to ${cfgPath} and applied live.`;
        await refreshControlStatus();
      } catch (e) {
        msgEl.className = 'status-banner err mt-12';
        msgEl.textContent = e.message;
      }
    });

    if ($('cc-transparent-all-ports')) {
      $('cc-transparent-all-ports').onchange = (e) => {
        if ($('cc-transparent-ports')) $('cc-transparent-ports').disabled = e.target.checked;
      };
    }

    if ($('cc-clear-session-bypass')) {
      $('cc-clear-session-bypass').onclick = async () => {
        try {
          await api('/api/control/settings', { method: 'POST', body: { clear_session_passthrough: true } });
          toast('Cleared session auto-passthrough cache.');
          await refreshControlStatus();
        } catch (e) { toast(e.message); }
      };
    }

    if ($('cc-save-ports')) {
      $('cc-save-ports').onclick = async () => withButtonLoading($('cc-save-ports'), 'Applying...', async () => {
        const msgEl = $('cc-ports-msg');
        try {
          const httpPort = Number($('cc-http-port').value);
          const socksPort = Number($('cc-socks-port').value);
          const transpPort = Number($('cc-transparent-port').value);
          if (!Number.isInteger(httpPort) || httpPort < 1 || httpPort > 65535) {
            throw new Error('HTTP Proxy Port must be an integer between 1 and 65535.');
          }
          if (!Number.isInteger(socksPort) || socksPort < 0 || socksPort > 65535) {
            throw new Error('SOCKS5 Port must be 0 (disabled) or 1..65535.');
          }
          if (!Number.isInteger(transpPort) || transpPort < 0 || transpPort > 65535) {
            throw new Error('Transparent Listener Port must be 0 (disabled) or 1..65535.');
          }
          const rawPorts = $('cc-transparent-ports').value
            .split(/[, \t\n;]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          const parsedPorts = rawPorts.map((tok) => {
            const n = Number(tok);
            if (!Number.isInteger(n) || n < 1 || n > 65535) {
              throw new Error(`Invalid target port '${tok}' (must be 1..65535).`);
            }
            return n;
          });
          const res = await api('/api/control/settings', {
            method: 'POST',
            body: {
              http_proxy_port: httpPort,
              socks5_port: socksPort,
              transparent_port: transpPort,
              transparent_ports: parsedPorts.length ? parsedPorts : [80, 443],
              transparent_all_ports: Boolean($('cc-transparent-all-ports').checked),
              auto_passthrough_on_tls_error: Boolean($('cc-auto-passthrough').checked),
              ...( $('cc-tls-fail-threshold') ? { tls_fail_threshold: Math.max(0, Math.min(20, Number($('cc-tls-fail-threshold').value) || 0)) } : {} ),
            },
          });
          msgEl.className = 'status-banner ok mt-12';
          const cfgPath = res.config_file || $('control-config-file-path')?.textContent || 'config.yaml';
          const extra = (res.notes && res.notes.length) ? ` ${res.notes.join(' ')}` : '';
          msgEl.textContent = `Port configuration saved to ${cfgPath}.${extra}`;
          await refreshControlStatus();
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }

    $('btn-check-update').onclick = async () => withButtonLoading($('btn-check-update'), 'Checking...', async () => {
      try {
        const res = await api('/api/update/check');
        renderUpdateResult(res);
      } catch (e) {
        const box = $('about-update-status');
        box.className = 'status-banner err';
        box.textContent = `Update check failed: ${e.message}`;
      }
    });

    wireAiEvents();
    $('modal-close').onclick = closeModal;
    $('modal-backdrop').onclick = (e) => { if (e.target === $('modal-backdrop')) closeModal(); };
  }

  let aiCatalog = { decision_providers: [], llm_presets: [], llm_models: [], dec_models: [] };

  function setVerboseBox(prefix, title, payload, openByDefault) {
    const det = $(`${prefix}-verbose`);
    const sum = $(`${prefix}-verbose-summary`);
    const pre = $(`${prefix}-verbose-body`);
    if (!det || !sum || !pre) return;
    sum.textContent = title;
    pre.textContent = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
    det.classList.remove('hidden');
    det.open = !!openByDefault;
  }

  function updateLlmAuthVisibility() {
    const mode = $('ai-llm-auth-mode')?.value || 'api_key';
    $('ai-llm-apikey-wrap')?.classList.toggle('hidden', mode === 'google_credentials');
    $('ai-llm-google-wrap')?.classList.toggle('hidden', mode !== 'google_credentials');
  }

  function updateLlmModelMeta() {
    const metaEl = $('ai-llm-model-meta');
    if (!metaEl) return;
    const id = ($('ai-llm-model')?.value || '').trim();
    const found = (aiCatalog.llm_models || []).find((m) => m.id === id);
    if (!found) {
      metaEl.textContent = '';
      return;
    }
    const parts = [];
    if (found.context_window) parts.push(`ctx=${found.context_window.toLocaleString()}`);
    if (found.max_tokens) parts.push(`max_out=${found.max_tokens.toLocaleString()}`);
    if (found.supports_thinking) parts.push('thinking=supported');
    metaEl.textContent = parts.length ? `Model metadata: ${parts.join(' · ')}` : '';
  }

  const COMBO_MAX_VISIBLE = 120;
  const comboControllers = {};

  function modelOptionFromCatalog(m) {
    const hints = [];
    if (m.context_window) hints.push(`${m.context_window.toLocaleString()} ctx`);
    if (m.supports_thinking) hints.push('thinking');
    return {
      value: m.id,
      sublabel: m.name && m.name !== m.id ? m.name : '',
      hint: hints.join(' · '),
    };
  }

  function createCombobox(inputId, { onCommit } = {}) {
    const input = $(inputId);
    if (!input) return null;
    const wrap = input.closest('.es-combo');
    const toggle = wrap?.querySelector('.es-combo-toggle');
    const list = wrap?.querySelector('.es-combo-list');
    if (!wrap || !list) return null;

    const state = {
      options: [],
      committed: input.value || '',
      open: false,
      active: 0,
      moved: false,
      filtered: [],
    };

    function sortOptions(raw) {
      const seen = new Set();
      const rows = [];
      for (const o of raw || []) {
        const row = typeof o === 'string' ? { value: o, sublabel: '', hint: '' } : o;
        if (!row || !row.value || seen.has(row.value)) continue;
        seen.add(row.value);
        rows.push(row);
      }
      return rows.sort((a, b) =>
        a.value.localeCompare(b.value, undefined, { numeric: true, sensitivity: 'base' })
      );
    }

    function getQuery() {
      const text = input.value;
      return text === state.committed ? '' : text.trim().toLowerCase();
    }

    function computeFiltered() {
      const q = getQuery();
      if (!q) return state.options;
      return state.options.filter(
        (o) =>
          o.value.toLowerCase().includes(q) ||
          (o.sublabel && o.sublabel.toLowerCase().includes(q)) ||
          (o.hint && o.hint.toLowerCase().includes(q))
      );
    }

    function syncHighlight() {
      const btns = list.querySelectorAll('.es-combo-option');
      const q = getQuery();
      const idx = state.filtered.length ? Math.min(state.active, Math.min(state.filtered.length, COMBO_MAX_VISIBLE) - 1) : 0;
      const rowWins = state.filtered.length > 0 && (state.moved || Boolean(q));
      btns.forEach((b, i) => {
        const isAct = i === idx && rowWins;
        b.classList.toggle('active', isAct);
        if (isAct) {
          input.setAttribute('aria-activedescendant', b.id);
        }
      });
      if (!rowWins) input.removeAttribute('aria-activedescendant');
    }

    function scrollActiveIntoView() {
      const btns = list.querySelectorAll('.es-combo-option');
      const idx = state.filtered.length ? Math.min(state.active, btns.length - 1) : 0;
      if (btns[idx]) btns[idx].scrollIntoView({ block: 'nearest' });
    }

    function renderList() {
      state.filtered = computeFiltered();
      const shown = state.filtered.slice(0, COMBO_MAX_VISIBLE);
      const hidden = state.filtered.length - shown.length;
      list.textContent = '';

      if (!shown.length) {
        const empty = document.createElement('div');
        empty.className = 'es-combo-empty';
        empty.textContent = state.options.length
          ? 'No matching models in cached list — press Enter to use typed ID'
          : 'No models cached yet — click Refresh Models or type any model ID';
        list.appendChild(empty);
        input.removeAttribute('aria-activedescendant');
        return;
      }

      shown.forEach((row, i) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.id = `${inputId}-opt-${i}`;
        btn.className = 'es-combo-option';
        btn.setAttribute('role', 'option');
        btn.setAttribute('aria-selected', row.value === state.committed ? 'true' : 'false');

        const lbl = document.createElement('span');
        lbl.className = 'es-combo-opt-label';
        lbl.textContent = row.value;
        if (row.sublabel) {
          const sub = document.createElement('span');
          sub.className = 'es-combo-opt-sub';
          sub.textContent = `— ${row.sublabel}`;
          lbl.appendChild(sub);
        }
        btn.appendChild(lbl);

        if (row.hint) {
          const h = document.createElement('span');
          h.className = 'es-combo-opt-hint';
          h.textContent = row.hint;
          btn.appendChild(h);
        }

        btn.onmousedown = (e) => {
          e.preventDefault();
          commit(row.value);
        };
        btn.onmouseenter = () => {
          state.active = i;
          syncHighlight();
        };
        list.appendChild(btn);
      });

      if (hidden > 0) {
        const more = document.createElement('div');
        more.className = 'es-combo-more';
        more.textContent = `+${hidden.toLocaleString()} more model(s) — keep typing to filter`;
        list.appendChild(more);
      }

      syncHighlight();
    }

    function show() {
      const r = input.getBoundingClientRect();
      const flip = Boolean(r && window.innerHeight - r.bottom < 280 && r.top > 280);
      list.classList.toggle('flip-up', flip);
      const curIdx = state.options.findIndex((o) => o.value === state.committed);
      state.active = curIdx >= 0 && curIdx < COMBO_MAX_VISIBLE ? curIdx : 0;
      state.moved = curIdx >= 0 && curIdx < COMBO_MAX_VISIBLE;
      state.open = true;
      input.setAttribute('aria-expanded', 'true');
      list.classList.remove('hidden');
      renderList();
      scrollActiveIntoView();
    }

    function hide() {
      state.open = false;
      input.setAttribute('aria-expanded', 'false');
      input.removeAttribute('aria-activedescendant');
      list.classList.add('hidden');
    }

    function commit(val) {
      const next = (val || '').trim();
      hide();
      state.committed = next;
      input.value = next;
      if (onCommit) onCommit(next);
    }

    function revert() {
      hide();
      input.value = state.committed;
      if (onCommit) onCommit(state.committed);
    }

    input.addEventListener('focus', () => {
      if (!state.open) show();
    });

    input.addEventListener('input', () => {
      if (!state.open) show();
      state.active = 0;
      state.moved = false;
      renderList();
      if (onCommit) onCommit(input.value.trim());
    });

    input.addEventListener('blur', () => {
      const trimmed = input.value.trim();
      if (trimmed === state.committed) {
        hide();
        return;
      }
      if (!trimmed && state.committed) {
        revert();
        return;
      }
      commit(trimmed);
    });

    input.addEventListener('keydown', (e) => {
      const visibleCount = Math.min(state.filtered.length, COMBO_MAX_VISIBLE);
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        if (!state.open) {
          show();
          return;
        }
        if (!visibleCount) return;
        const cur = Math.min(state.active, visibleCount - 1);
        state.active = e.key === 'ArrowDown'
          ? (cur + 1) % visibleCount
          : (cur - 1 + visibleCount) % visibleCount;
        state.moved = true;
        syncHighlight();
        scrollActiveIntoView();
        return;
      }
      if (state.open && (e.key === 'Home' || e.key === 'End')) {
        e.preventDefault();
        if (!visibleCount) return;
        state.active = e.key === 'Home' ? 0 : visibleCount - 1;
        state.moved = true;
        syncHighlight();
        scrollActiveIntoView();
        return;
      }
      if (e.key === 'Enter') {
        e.preventDefault();
        const q = getQuery();
        const idx = visibleCount ? Math.min(state.active, visibleCount - 1) : 0;
        const row = state.open && visibleCount ? state.filtered[idx] : null;
        const chosen = row && (state.moved || Boolean(q)) ? row.value : input.value.trim();
        commit(chosen);
        return;
      }
      if (e.key === 'Escape' && state.open) {
        e.preventDefault();
        e.stopPropagation();
        hide();
      }
    });

    if (toggle) {
      toggle.onmousedown = (e) => {
        e.preventDefault();
        if (state.open) {
          hide();
        } else {
          input.focus();
          show();
        }
      };
    }

    const ctrl = {
      setOptions(models, currentModel) {
        state.options = sortOptions((models || []).map(modelOptionFromCatalog));
        if (typeof currentModel === 'string') {
          state.committed = currentModel;
          input.value = currentModel;
        } else {
          state.committed = input.value.trim();
        }
        if (state.open) renderList();
      },
      setValue(val) {
        state.committed = (val || '').trim();
        input.value = state.committed;
        if (state.open) renderList();
      },
    };
    comboControllers[inputId] = ctrl;
    return ctrl;
  }

  function populateModelSelect(inputId, models, currentModel) {
    const id = inputId.replace(/-select$/, '');
    const countEl = $(`${id}s-count`);
    if (countEl) {
      countEl.textContent = models && models.length ? `(${models.length} cached)` : '';
    }
    const ctrl = comboControllers[id];
    if (ctrl) {
      ctrl.setOptions(models || [], currentModel);
    } else if ($(id) && typeof currentModel === 'string') {
      $(id).value = currentModel;
    }
  }

  function updateDecisionProviderVisibility() {
    const prov = $('ai-dec-provider')?.value || 'google';
    $('ai-dec-account-wrap')?.classList.toggle('hidden', prov !== 'cloudflare');
  }

  function readLlmDraft() {
    const maxTok = Number($('ai-llm-max-tokens')?.value) || 1024;
    const timeoutSecs = Number($('ai-llm-timeout')?.value) || 90;
    const rawSteps = $('ai-llm-max-steps')?.value;
    const maxSteps = rawSteps === '' || rawSteps == null ? 0 : Math.max(0, Number(rawSteps) || 0);
    return {
      enabled: Boolean($('ai-llm-enabled')?.checked),
      api: $('ai-llm-api')?.value || 'openai-completions',
      name: ($('ai-llm-name')?.value || '').trim(),
      base_url: ($('ai-llm-base-url')?.value || '').trim(),
      auth_mode: $('ai-llm-auth-mode')?.value || 'api_key',
      api_key: ($('ai-llm-api-key')?.value || '').trim(),
      auth_header: Boolean($('ai-llm-auth-header')?.checked),
      credentials_file: ($('ai-llm-creds-file')?.value || '').trim(),
      gcp_project: ($('ai-llm-gcp-project')?.value || '').trim(),
      gcp_location: ($('ai-llm-gcp-location')?.value || '').trim(),
      default_model: ($('ai-llm-model')?.value || '').trim(),
      max_tokens: maxTok,
      timeout_secs: timeoutSecs,
      max_tool_steps: maxSteps,
      thinking_enabled: Boolean($('ai-llm-thinking-enabled')?.checked),
      thinking_effort: $('ai-llm-thinking-effort')?.value || 'none',
      models: aiCatalog.llm_models || [],
    };
  }

  function readDecisionDraft() {
    return {
      enabled: Boolean($('ai-dec-enabled')?.checked),
      provider: $('ai-dec-provider')?.value || 'google',
      endpoint: ($('ai-dec-endpoint')?.value || '').trim(),
      api_key: ($('ai-dec-api-key')?.value || '').trim(),
      account_id: ($('ai-dec-account-id')?.value || '').trim(),
      model: ($('ai-dec-model')?.value || '').trim(),
      timeout_secs: Number($('ai-dec-timeout')?.value) || 45,
      models: aiCatalog.dec_models || [],
    };
  }

  let savedLlmSig = '';
  let savedDecSig = '';
  let savedLlmFieldsSig = '';
  let savedDecFieldsSig = '';

  function draftSig(obj) {
    const copy = Object.assign({}, obj);
    delete copy.models;
    return JSON.stringify(copy);
  }

  function draftSigNoEnabled(obj) {
    const copy = Object.assign({}, obj);
    delete copy.models;
    delete copy.enabled;
    return JSON.stringify(copy);
  }

  function ensureDirtyBadge(saveBtnId, badgeId, isDirty) {
    const btn = $(saveBtnId);
    if (!btn) return;
    let badge = $(badgeId);
    if (isDirty) {
      if (!badge) {
        badge = el('span', 'ai-dirty-badge', 'Unsaved changes');
        badge.id = badgeId;
        btn.parentElement?.appendChild(badge);
      }
      badge.classList.remove('hidden');
    } else if (badge) {
      badge.classList.add('hidden');
    }
  }

  function isLlmDirty() {
    return Boolean(savedLlmSig) && draftSig(readLlmDraft()) !== savedLlmSig;
  }

  function isDecDirty() {
    return Boolean(savedDecSig) && draftSig(readDecisionDraft()) !== savedDecSig;
  }

  function refreshAiDirtyBadges() {
    ensureDirtyBadge('ai-llm-save', 'ai-llm-dirty-badge', isLlmDirty());
    ensureDirtyBadge('ai-dec-save', 'ai-dec-dirty-badge', isDecDirty());
  }

  function appendSaveShortcut(msgEl, saveBtnId, label) {
    msgEl.appendChild(document.createTextNode(' '));
    const saveNow = el('button', 'btn btn-xs btn-primary', label);
    saveNow.type = 'button';
    saveNow.onclick = () => $(saveBtnId)?.click();
    msgEl.appendChild(saveNow);
  }

  function renderAiConfig(data) {
    if (!data || !data.llm || !data.decision) return;
    aiCatalog.decision_providers = data.decision_providers || [];
    aiCatalog.llm_presets = data.llm_presets || [];
    aiCatalog.llm_models = data.llm.models || [];
    aiCatalog.dec_models = data.decision.models || [];

    const presetSel = $('ai-llm-preset');
    if (presetSel && presetSel.options.length <= 1) {
      aiCatalog.llm_presets.forEach((p) => {
        const opt = document.createElement('option');
        opt.value = p.id;
        opt.textContent = `${p.name} (${p.api})`;
        presetSel.appendChild(opt);
      });
    }

    const l = data.llm;
    aiCatalog.llm_config = l;
    if ($('ai-llm-enabled')) $('ai-llm-enabled').checked = !!l.enabled;
    if ($('ai-llm-status-badge')) {
      $('ai-llm-status-badge').textContent = l.enabled ? 'ON' : 'OFF';
      $('ai-llm-status-badge').className = l.enabled ? 'badge badge-ok' : 'badge badge-warn';
    }
    if (l.enabled) {
      const llmMsgEl = $('ai-llm-msg');
      if (llmMsgEl && llmMsgEl.textContent && llmMsgEl.textContent.includes('AI LLM Engine is OFF')) {
        llmMsgEl.textContent = '';
        llmMsgEl.className = 'status-banner hidden mt-12';
      }
    }
    if ($('ai-llm-api')) $('ai-llm-api').value = l.api || 'openai-completions';
    if ($('ai-llm-name')) $('ai-llm-name').value = l.name || '';
    if ($('ai-llm-base-url')) $('ai-llm-base-url').value = l.base_url || '';
    if ($('ai-llm-auth-mode')) $('ai-llm-auth-mode').value = l.auth_mode || 'api_key';
    if ($('ai-llm-api-key')) $('ai-llm-api-key').value = l.api_key_display || '';
    if ($('ai-llm-auth-header')) $('ai-llm-auth-header').checked = l.auth_header !== false;
    if ($('ai-llm-creds-file')) $('ai-llm-creds-file').value = l.credentials_file || '';
    if ($('ai-llm-gcp-project')) $('ai-llm-gcp-project').value = l.gcp_project || '';
    if ($('ai-llm-gcp-location')) $('ai-llm-gcp-location').value = l.gcp_location || '';
    if ($('ai-llm-model')) $('ai-llm-model').value = l.default_model || '';
    if ($('ai-llm-max-tokens')) $('ai-llm-max-tokens').value = l.max_tokens || 1024;
    if ($('ai-llm-timeout')) $('ai-llm-timeout').value = l.timeout_secs || 90;
    if ($('ai-llm-max-steps')) $('ai-llm-max-steps').value = l.max_tool_steps ?? 0;
    if ($('ai-llm-thinking-enabled')) $('ai-llm-thinking-enabled').checked = !!l.thinking_enabled;
    if ($('ai-llm-thinking-effort')) $('ai-llm-thinking-effort').value = l.thinking_effort || 'none';
    populateModelSelect('ai-llm-model-select', aiCatalog.llm_models, l.default_model);
    updateLlmAuthVisibility();
    updateLlmModelMeta();

    const authBadge = $('ai-llm-auth-badge');
    if (authBadge) {
      if (l.auth_mode === 'google_credentials') {
        const ok = l.credentials_info && l.credentials_info.exists && !l.credentials_info.error;
        authBadge.textContent = ok
          ? `Google ADC (${l.credentials_info.cred_type}) · ${l.gcp_project_resolved || 'project unset'}`
          : (l.credentials_info?.error || 'Credentials missing');
        authBadge.className = ok ? 'badge badge-ok' : 'badge badge-warn';
      } else {
        const ok = !!(l.api_key_resolution && l.api_key_resolution.resolved);
        authBadge.textContent = l.api_key_resolution ? l.api_key_resolution.source_label : 'No key';
        authBadge.className = ok ? 'badge badge-ok' : 'badge badge-warn';
      }
    }
    if ($('ai-llm-creds-detail') && l.credentials_info) {
      $('ai-llm-creds-detail').textContent = l.credentials_info.error
        ? l.credentials_info.error
        : `Resolved file: ${l.credentials_info.path} (${l.credentials_info.cred_type || 'unknown'}) · project=${l.gcp_project_resolved || '-'} · loc=${l.gcp_location_resolved || '-'}`;
    }

    const d = data.decision;
    aiCatalog.dec_config = d;
    if ($('ai-dec-enabled')) $('ai-dec-enabled').checked = !!d.enabled;
    if ($('ai-dec-status-badge')) {
      $('ai-dec-status-badge').textContent = d.enabled ? 'ON' : 'OFF';
      $('ai-dec-status-badge').className = d.enabled ? 'badge badge-ok' : 'badge badge-warn';
    }
    if ($('ai-dec-cal-badge')) {
      $('ai-dec-cal-badge').textContent = d.calibrated ? 'CALIBRATED' : 'UNCALIBRATED';
      $('ai-dec-cal-badge').className = d.calibrated ? 'badge badge-ok' : 'badge';
    }
    if ($('ai-dec-key-badge')) {
      const ok = !!(d.api_key_resolution && d.api_key_resolution.resolved);
      $('ai-dec-key-badge').textContent = d.api_key_resolution ? d.api_key_resolution.source_label : 'No key';
      $('ai-dec-key-badge').className = ok ? 'badge badge-ok' : 'badge badge-warn';
    }
    if ($('ai-dec-provider')) $('ai-dec-provider').value = d.provider || 'google';
    if ($('ai-dec-endpoint')) $('ai-dec-endpoint').value = d.endpoint || '';
    if ($('ai-dec-api-key')) $('ai-dec-api-key').value = d.api_key_display || '';
    if ($('ai-dec-account-id')) $('ai-dec-account-id').value = d.account_id || '';
    if ($('ai-dec-model')) $('ai-dec-model').value = d.model || '';
    if ($('ai-dec-timeout')) $('ai-dec-timeout').value = d.timeout_secs || 45;
    populateModelSelect('ai-dec-model-select', aiCatalog.dec_models, d.model);
    updateDecisionProviderVisibility();
    savedLlmSig = draftSig(readLlmDraft());
    savedDecSig = draftSig(readDecisionDraft());
    savedLlmFieldsSig = draftSigNoEnabled(readLlmDraft());
    savedDecFieldsSig = draftSigNoEnabled(readDecisionDraft());
    refreshAiDirtyBadges();
    renderAiDrawerContext();
  }

  async function refreshAiConfig() {
    try {
      const data = await api('/api/ai/config');
      renderAiConfig(data);
    } catch (_) {}
  }

  function wireAiEvents() {
    if ($('ai-llm-enabled')) {
      $('ai-llm-enabled').onchange = async () => {
        const wantOn = Boolean($('ai-llm-enabled').checked);
        const msgEl = $('ai-llm-msg');
        if ($('ai-llm-status-badge')) {
          $('ai-llm-status-badge').textContent = wantOn ? 'ON' : 'OFF';
          $('ai-llm-status-badge').className = wantOn ? 'badge badge-ok' : 'badge badge-warn';
        }
        refreshAiDirtyBadges();
        const savedL = aiCatalog.llm_config || {};
        const savedResolved = savedL.auth_mode === 'google_credentials'
          ? Boolean(savedL.credentials_info?.exists && !savedL.credentials_info?.error)
          : Boolean(savedL.api_key_resolution?.resolved);
        const savedReady = savedResolved && Boolean((savedL.default_model || '').trim());
        const fieldsDirty = Boolean(savedLlmFieldsSig) && draftSigNoEnabled(readLlmDraft()) !== savedLlmFieldsSig;
        if ((wantOn && !savedReady) || fieldsDirty) {
          if (msgEl) {
            msgEl.className = 'status-banner warn mt-12';
            msgEl.textContent = wantOn && !savedReady
              ? 'AI LLM Engine enabled in draft (not saved yet) — finish configuring provider, credentials & model, then click Save LLM Config.'
              : 'Unsaved changes in AI LLM Engine — click Save LLM Config to persist.';
            appendSaveShortcut(msgEl, 'ai-llm-save', 'Save LLM Config');
          }
          return;
        }
        try {
          const res = await api('/api/ai/config', { method: 'POST', body: { llm: readLlmDraft() } });
          renderAiConfig(res.ai);
          msgEl.className = wantOn ? 'status-banner ok mt-12' : 'status-banner mt-12';
          msgEl.textContent = wantOn
            ? `AI LLM Engine ENABLED (${res.ai?.llm?.default_model || 'no model set yet'}) and saved.`
            : 'AI LLM Engine turned OFF and saved.';
        } catch (e) {
          $('ai-llm-enabled').checked = !wantOn;
          refreshAiDirtyBadges();
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      };
    }
    if ($('ai-dec-enabled')) {
      $('ai-dec-enabled').onchange = async () => {
        const wantOn = Boolean($('ai-dec-enabled').checked);
        const msgEl = $('ai-dec-msg');
        if ($('ai-dec-status-badge')) {
          $('ai-dec-status-badge').textContent = wantOn ? 'ON' : 'OFF';
          $('ai-dec-status-badge').className = wantOn ? 'badge badge-ok' : 'badge badge-warn';
        }
        refreshAiDirtyBadges();
        const savedD = aiCatalog.dec_config || {};
        const savedReady = Boolean(savedD.api_key_resolution?.resolved) && Boolean((savedD.model || '').trim());
        const fieldsDirty = Boolean(savedDecFieldsSig) && draftSigNoEnabled(readDecisionDraft()) !== savedDecFieldsSig;
        if ((wantOn && !savedReady) || fieldsDirty) {
          if (msgEl) {
            msgEl.className = 'status-banner warn mt-12';
            msgEl.textContent = wantOn && !savedReady
              ? 'AI Decision Engine enabled in draft (not saved yet) — configure provider, API key & model, then click Save Decision Config.'
              : 'Unsaved changes in AI Decision Engine — click Save Decision Config to persist.';
            appendSaveShortcut(msgEl, 'ai-dec-save', 'Save Decision Config');
          }
          return;
        }
        try {
          const res = await api('/api/ai/config', { method: 'POST', body: { decision: readDecisionDraft() } });
          renderAiConfig(res.ai);
          msgEl.className = wantOn ? 'status-banner ok mt-12' : 'status-banner mt-12';
          msgEl.textContent = wantOn
            ? `AI Decision Engine ENABLED (${res.ai?.decision?.provider}/${res.ai?.decision?.model || 'default'}) and saved.`
            : 'AI Decision Engine turned OFF and saved.';
        } catch (e) {
          $('ai-dec-enabled').checked = !wantOn;
          refreshAiDirtyBadges();
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      };
    }
    if ($('ai-llm-auth-mode')) $('ai-llm-auth-mode').onchange = updateLlmAuthVisibility;
    createCombobox('ai-llm-model', {
      onCommit: () => updateLlmModelMeta(),
    });
    createCombobox('ai-dec-model');
    if ($('ai-llm-preset')) {
      $('ai-llm-preset').onchange = (e) => {
        const p = (aiCatalog.llm_presets || []).find((x) => x.id === e.target.value);
        if (!p) return;
        $('ai-llm-api').value = p.api;
        $('ai-llm-name').value = p.name;
        $('ai-llm-base-url').value = p.base_url;
        $('ai-llm-auth-mode').value = p.auth_mode;
        $('ai-llm-auth-header').checked = !!p.auth_header;
        if (p.api_key) $('ai-llm-api-key').value = p.api_key;
        if (p.default_model) {
          comboControllers['ai-llm-model']?.setValue(p.default_model);
          updateLlmModelMeta();
        }
        if ($('ai-llm-enabled') && !$('ai-llm-enabled').checked) {
          $('ai-llm-enabled').checked = true;
          if ($('ai-llm-status-badge')) {
            $('ai-llm-status-badge').textContent = 'ON';
            $('ai-llm-status-badge').className = 'badge badge-ok';
          }
        }
        updateLlmAuthVisibility();
        refreshAiDirtyBadges();
        const msgEl = $('ai-llm-msg');
        if (msgEl) {
          msgEl.className = 'status-banner warn mt-12';
          msgEl.textContent = `Applied preset "${p.name}" (unsaved draft).`;
          appendSaveShortcut(msgEl, 'ai-llm-save', 'Save LLM Config');
        }
        e.target.value = '';
      };
    }

    if ($('ai-llm-save')) {
      $('ai-llm-save').onclick = async () => withButtonLoading($('ai-llm-save'), 'Saving...', async () => {
        const msgEl = $('ai-llm-msg');
        try {
          const draft = readLlmDraft();
          const res = await api('/api/ai/config', { method: 'POST', body: { llm: draft } });
          renderAiConfig(res.ai);
          const cfgPath = res.config_file || $('control-config-file-path')?.textContent || 'config.yaml';
          if (!res.ai?.llm?.enabled && res.ai?.llm?.default_model) {
            msgEl.className = 'status-banner warn mt-12';
            msgEl.textContent = '';
            msgEl.appendChild(document.createTextNode(`Saved to ${cfgPath}, but AI LLM Engine is OFF. `));
            const enBtn = el('button', 'btn btn-xs btn-primary', 'Enable AI LLM Now');
            enBtn.type = 'button';
            enBtn.onclick = () => quickEnableAiLlm(null);
            msgEl.appendChild(enBtn);
          } else {
            msgEl.className = 'status-banner ok mt-12';
            msgEl.textContent = `LLM configuration saved to ${cfgPath}.`;
          }
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }

    if ($('ai-llm-refresh-models')) {
      $('ai-llm-refresh-models').onclick = async () => withButtonLoading($('ai-llm-refresh-models'), 'Loading...', async () => {
        const msgEl = $('ai-llm-msg');
        setBannerBusy(msgEl, 'Fetching models from LLM provider...');
        try {
          const res = await api('/api/ai/llm/models', { method: 'POST', body: { draft: readLlmDraft(), save: true } });
          if (res.ok) {
            aiCatalog.llm_models = res.models || [];
            if (!$('ai-llm-model').value && aiCatalog.llm_models.length) {
              $('ai-llm-model').value = aiCatalog.llm_models[0].id;
            }
            populateModelSelect('ai-llm-model-select', aiCatalog.llm_models, $('ai-llm-model').value);
            updateLlmModelMeta();
            msgEl.className = 'status-banner ok mt-12';
            msgEl.textContent = `Loaded ${aiCatalog.llm_models.length} model(s) (${res.latency_ms}ms)${res.note ? ' · ' + res.note : ''}`;
            setVerboseBox('ai-llm', `Models Response (HTTP ${res.http_status || '-'}, ${res.latency_ms}ms)`, res, false);
          } else {
            msgEl.className = 'status-banner err mt-12';
            msgEl.textContent = res.error || 'Model discovery failed';
            setVerboseBox('ai-llm', `Model Discovery Error (HTTP ${res.http_status || '-'})`, res, true);
          }
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }

    async function runLlmTest(btn, mode) {
      await withButtonLoading(btn, mode === 'ping' ? 'Pinging...' : 'Testing...', async () => {
        const msgEl = $('ai-llm-msg');
        setBannerBusy(msgEl, mode === 'ping' ? 'Sending live "ping" call to model...' : 'Testing provider connection...');
        try {
          const res = await api('/api/ai/llm/test', {
            method: 'POST',
            body: { mode, prompt: mode === 'ping' ? 'Reply with exactly: pong' : null, draft: readLlmDraft() },
          });
          if (res.ok && isLlmDirty()) {
            msgEl.className = 'status-banner warn mt-12';
            msgEl.textContent = `${res.summary || 'OK'} — tested UNSAVED draft; click Save LLM Config to apply.`;
            appendSaveShortcut(msgEl, 'ai-llm-save', 'Save LLM Config');
          } else {
            msgEl.className = res.ok ? 'status-banner ok mt-12' : 'status-banner err mt-12';
            msgEl.textContent = res.summary || (res.ok ? 'OK' : res.error || 'Failed');
          }
          setVerboseBox(
            'ai-llm',
            `LLM ${mode.toUpperCase()} ${res.ok ? 'OK' : 'ERROR'} (HTTP ${res.http_status || '-'}, ${res.latency_ms}ms)`,
            res,
            !res.ok
          );
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }
    if ($('ai-llm-test-conn')) $('ai-llm-test-conn').onclick = () => runLlmTest($('ai-llm-test-conn'), 'connection');
    if ($('ai-llm-test-ping')) $('ai-llm-test-ping').onclick = () => runLlmTest($('ai-llm-test-ping'), 'ping');

    if ($('ai-dec-provider')) {
      $('ai-dec-provider').onchange = (e) => {
        updateDecisionProviderVisibility();
        const meta = (aiCatalog.decision_providers || []).find((p) => p.id === e.target.value);
        if (meta) {
          $('ai-dec-endpoint').value = meta.default_endpoint;
          comboControllers['ai-dec-model']?.setValue(meta.default_model);
          $('ai-dec-api-key').value = `$${meta.key_env}`;
          if ($('ai-dec-cal-badge')) {
            $('ai-dec-cal-badge').textContent = meta.calibrated_default ? 'CALIBRATED' : 'UNCALIBRATED';
            $('ai-dec-cal-badge').className = meta.calibrated_default ? 'badge badge-ok' : 'badge';
          }
        }
        refreshAiDirtyBadges();
      };
    }
    if ($('ai-dec-save')) {
      $('ai-dec-save').onclick = async () => withButtonLoading($('ai-dec-save'), 'Saving...', async () => {
        const msgEl = $('ai-dec-msg');
        try {
          const res = await api('/api/ai/config', { method: 'POST', body: { decision: readDecisionDraft() } });
          renderAiConfig(res.ai);
          const cfgPath = res.config_file || $('control-config-file-path')?.textContent || 'config.yaml';
          if (!res.ai?.decision?.enabled && res.ai?.decision?.model) {
            msgEl.className = 'status-banner warn mt-12';
            msgEl.textContent = `Saved to ${cfgPath}, but AI Decision Engine is currently OFF — flip "Enable Engine" ON (top-right) to activate it.`;
          } else {
            msgEl.className = 'status-banner ok mt-12';
            msgEl.textContent = `Decision engine configuration saved to ${cfgPath}.`;
          }
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }
    if ($('ai-dec-refresh-models')) {
      $('ai-dec-refresh-models').onclick = async () => withButtonLoading($('ai-dec-refresh-models'), 'Loading...', async () => {
        const msgEl = $('ai-dec-msg');
        setBannerBusy(msgEl, 'Fetching decision models...');
        try {
          const res = await api('/api/ai/decision/models', { method: 'POST', body: { draft: readDecisionDraft(), save: true } });
          if (res.ok) {
            aiCatalog.dec_models = res.models || [];
            populateModelSelect('ai-dec-model-select', aiCatalog.dec_models, $('ai-dec-model').value);
            msgEl.className = 'status-banner ok mt-12';
            msgEl.textContent = `Loaded ${aiCatalog.dec_models.length} model(s) (${res.latency_ms}ms)${res.note ? ' · ' + res.note : ''}`;
            setVerboseBox('ai-dec', `Decision Models (HTTP ${res.http_status || '-'}, ${res.latency_ms}ms)`, res, false);
          } else {
            msgEl.className = 'status-banner err mt-12';
            msgEl.textContent = res.error || 'Model discovery failed';
            setVerboseBox('ai-dec', `Decision Models Error (HTTP ${res.http_status || '-'})`, res, true);
          }
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }
    async function runDecTest(btn, mode) {
      await withButtonLoading(btn, 'Testing...', async () => {
        const msgEl = $('ai-dec-msg');
        setBannerBusy(msgEl, mode === 'connection' ? 'Testing decision provider connection...' : 'Running live schema v1 decision probe...');
        try {
          const res = await api('/api/ai/decision/test', { method: 'POST', body: { mode, draft: readDecisionDraft() } });
          if (res.ok && isDecDirty()) {
            msgEl.className = 'status-banner warn mt-12';
            msgEl.textContent = `${res.summary || 'OK'} — tested UNSAVED draft; queued decisions still use the saved config until saved.`;
            appendSaveShortcut(msgEl, 'ai-dec-save', 'Save Decision Config');
          } else {
            msgEl.className = res.ok ? 'status-banner ok mt-12' : 'status-banner err mt-12';
            msgEl.textContent = res.summary || (res.ok ? 'OK' : res.error || 'Failed');
          }
          setVerboseBox(
            'ai-dec',
            `Decision ${mode.toUpperCase()} ${res.ok ? 'OK' : 'ERROR'} (HTTP ${res.http_status || '-'}, ${res.latency_ms}ms)`,
            res,
            !res.ok
          );
        } catch (e) {
          msgEl.className = 'status-banner err mt-12';
          msgEl.textContent = e.message;
        }
      });
    }
    if ($('ai-dec-test-conn')) $('ai-dec-test-conn').onclick = () => runDecTest($('ai-dec-test-conn'), 'connection');
    if ($('ai-dec-test-eval')) $('ai-dec-test-eval').onclick = () => runDecTest($('ai-dec-test-eval'), 'decision');

    [
      'ai-llm-api', 'ai-llm-name', 'ai-llm-base-url', 'ai-llm-auth-mode',
      'ai-llm-api-key', 'ai-llm-auth-header', 'ai-llm-creds-file',
      'ai-llm-gcp-project', 'ai-llm-gcp-location', 'ai-llm-model',
      'ai-llm-max-tokens', 'ai-llm-timeout', 'ai-llm-max-steps',
      'ai-llm-thinking-enabled', 'ai-llm-thinking-effort',
      'ai-dec-provider', 'ai-dec-endpoint', 'ai-dec-api-key',
      'ai-dec-account-id', 'ai-dec-model', 'ai-dec-timeout',
    ].forEach((id) => {
      const node = $(id);
      if (!node) return;
      node.addEventListener('input', refreshAiDirtyBadges);
      node.addEventListener('change', refreshAiDirtyBadges);
    });
  }

  // ---- File Vault (:8090 Read-Only Monitor + Opaque-UID Picker -> OS Elevation Seam) ----
  const vaultUiState = {
    auditEntries: [],
    pickerCrumbs: [],
    pickerItems: [],
    pickerFilter: '',
    pickerExpanded: false,
    selectedItem: null,
    lastPendingCount: 0,
    lastVaultCount: 0,
    lastUiPort: 8091,
    pollTimer: null,
  };

  function startVaultLivePoller() {
    if (vaultUiState.pollTimer) return;
    let tick = 0;
    vaultUiState.pollTimer = setInterval(async () => {
      tick += 1;
      const onVaultTab = state.activeTab === 'vault';
      if (!onVaultTab && vaultUiState.lastVaultCount === 0 && tick % 4 !== 0) return;
      if (!onVaultTab && tick % 2 !== 0) return;
      try {
        const prevPending = vaultUiState.lastPendingCount;
        const statusRes = await api('/api/vault/status');
        renderVaultStatus(statusRes);
        const curPending = Number((statusRes && statusRes.status && statusRes.status.pending_count) || 0);
        if (curPending > prevPending && prevPending === 0) {
          toast(`File Vault: ${curPending} process waiting for your approval — open the Approval Console to approve or deny.`);
        }
        if (onVaultTab && curPending !== prevPending) {
          const [auditRes, rulesRes] = await Promise.all([
            api('/api/vault/audit?limit=200'),
            api('/api/vault/rules'),
          ]);
          vaultUiState.auditEntries = (auditRes && auditRes.entries) || [];
          renderVaultAuditTable();
          renderVaultRulesTable(rulesRes || { rules: [], leases: [] });
        }
      } catch (e) {
        if (onVaultTab) console.debug('vault poll skipped:', e && e.message);
      }
    }, 1500);
  }

  function vaultCliPrefix() {
    const backend = String(vaultUiState.backend || '').toLowerCase();
    const isWin = backend.startsWith('windows') || /win/i.test(navigator.platform || '');
    return isWin ? 'gtap' : 'sudo gtap';
  }

  async function openVaultApprovalConsole() {
    const btn = $('btn-vault-open-console');
    const banner = $('vault-console-result');
    // Open the tab SYNCHRONOUSLY inside the click handler before awaiting Polkit/UAC
    // elevation so browsers do not block the popup once user-gesture activation expires.
    const preWin = window.open('about:blank', '_blank');
    if (preWin && preWin.document) {
      try {
        preWin.document.title = 'Glasstap File Vault — Authorizing...';
        const d = preWin.document;
        d.body.style.cssText = 'margin:0;padding:40px 24px;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;box-sizing:border-box;';
        const card = d.createElement('div');
        card.style.cssText = 'max-width:460px;padding:24px 28px;border-radius:12px;background:#1e293b;border:1px solid #334155;';
        const h = d.createElement('h2');
        h.style.cssText = 'margin:0 0 10px 0;font-size:18px;color:#f8fafc;';
        h.textContent = 'Authorizing File Vault Approval Console...';
        const p = d.createElement('p');
        p.style.cssText = 'margin:0;font-size:14px;line-height:1.5;color:#cbd5e1;';
        p.textContent = 'Complete your OS administrator password prompt (Polkit / macOS Admin / Windows UAC). This tab will open the isolated Approval Console automatically once verified.';
        card.append(h, p);
        d.body.appendChild(card);
      } catch (_) {}
    }
    const run = async () => {
      try {
        const res = await api('/api/vault/open-console', { method: 'POST', body: {} });
        if (res && res.url) {
          let opened = false;
          if (preWin && !preWin.closed) {
            try {
              preWin.opener = null;
              preWin.location.replace(res.url);
              opened = true;
            } catch (_) {}
          }
          if (!opened) {
            const win = window.open(res.url, '_blank', 'noopener');
            opened = Boolean(win);
          }
          if (banner) {
            banner.className = 'status-banner ok mb-12';
            banner.textContent = '';
            banner.appendChild(el('span', 'status-banner-line', `Minted 60s Approval Console session (via ${res.elevated_via || 'os_elevation'}).`));
            const link = el('a', 'btn btn-xs btn-primary', 'Open Approval Console Tab');
            link.href = res.url;
            link.target = '_blank';
            link.rel = 'noopener';
            banner.appendChild(link);
          }
          const pendingBanner = $('vault-pending-banner');
          if (pendingBanner && !pendingBanner.classList.contains('hidden')) {
            const actions = pendingBanner.querySelector('.toolbar-actions');
            if (actions && !actions.querySelector('.vault-minted-link')) {
              const link = el('a', 'btn btn-xs btn-primary vault-minted-link', 'Open Minted Console Tab');
              link.href = res.url;
              link.target = '_blank';
              link.rel = 'noopener';
              actions.prepend(link);
            }
          }
          if (!opened) {
            toast('Popup blocked — click "Open Approval Console Tab" in the File Vault banner.');
          }
        } else if (preWin && !preWin.closed) {
          preWin.close();
        }
      } catch (e) {
        if (preWin && !preWin.closed) {
          try { preWin.close(); } catch (_) {}
        }
        if (banner) {
          banner.className = 'status-banner warn mb-12';
          banner.textContent = '';
          banner.appendChild(el('span', 'status-banner-line', `Could not open Approval Console automatically: ${e.message}`));
          const cli = `${vaultCliPrefix()} vault panel --open`;
          const cbtn = el('button', 'btn btn-xs', 'Copy CLI');
          cbtn.type = 'button';
          cbtn.onclick = () => copyText(cli, 'Copied CLI command');
          banner.appendChild(cbtn);
        }
      }
    };
    if (btn) return withButtonLoading(btn, 'Authorizing...', run);
    return run();
  }

  async function unprotectVaultById(vaultId, vaultName) {
    const ok = window.confirm(`Unprotect "${vaultName}" (${vaultId}) and restore all files back to plain disk?\n\nYour OS administrator prompt (Polkit / macOS Admin / UAC) will appear to authorize.`);
    if (!ok) return;
    const banner = $('vault-console-result');
    try {
      const res = await api('/api/vault/unprotect', {
        method: 'POST',
        body: { vault_id: vaultId },
      });
      if (banner) {
        banner.className = 'status-banner ok mb-12';
        banner.textContent = `${res.message || `Unprotected ${vaultName}.`} (via ${res.elevated_via || 'os_elevation'})`;
      }
      toast(`Unprotected ${vaultName}`);
      await refreshVaultView();
    } catch (e) {
      if (banner) {
        banner.className = 'status-banner err mb-12';
        banner.textContent = '';
        banner.appendChild(el('span', 'status-banner-line', `Unprotect failed: ${e.message}`));
        const cli = `${vaultCliPrefix()} vault unprotect ${vaultId}`;
        const cbtn = el('button', 'btn btn-xs', 'Copy CLI');
        cbtn.type = 'button';
        cbtn.onclick = () => copyText(cli, 'Copied unprotect command');
        banner.appendChild(cbtn);
      }
    }
  }

  async function refreshVaultView() {
    try {
      const [statusRes, auditRes, rulesRes] = await Promise.all([
        api('/api/vault/status'),
        api('/api/vault/audit?limit=200'),
        api('/api/vault/rules'),
      ]);
      renderVaultStatus(statusRes);
      vaultUiState.auditEntries = (auditRes && auditRes.entries) || [];
      renderVaultAuditTable();
      renderVaultRulesTable(rulesRes || { rules: [], leases: [] });
      if (!vaultUiState.pickerCrumbs.length) {
        await loadVaultPickerRoots();
      }
    } catch (e) {
      const off = $('vault-offline-banner');
      if (off) {
        off.className = 'status-banner warn mb-12';
        off.textContent = 'Could not load File Vault telemetry: ' + e.message;
      }
    }
  }

  function renderVaultStatus(payload) {
    const st = (payload && payload.status) || {};
    const available = Boolean(payload && payload.available);
    const vaults = Array.isArray(st.vaults) ? st.vaults : [];
    const pending = Number(st.pending_count || 0);
    const uiPort = st.ui_port || 8091;
    vaultUiState.lastPendingCount = pending;
    vaultUiState.lastVaultCount = vaults.length;
    vaultUiState.lastUiPort = uiPort;
    vaultUiState.backend = st.backend || '';

    if ($('vault-kpi-count')) $('vault-kpi-count').textContent = String(vaults.length);
    if ($('vault-kpi-pending')) {
      $('vault-kpi-pending').textContent = String(pending);
      const pendingCard = $('vault-kpi-pending').closest('.kpi-card');
      if (pendingCard) pendingCard.classList.toggle('kpi-alert', pending > 0);
    }
    if ($('vault-kpi-leases')) $('vault-kpi-leases').textContent = String(st.active_leases || 0);
    if ($('vault-kpi-rules')) $('vault-kpi-rules').textContent = String(st.rule_count || 0);
    if ($('vault-backend-badge')) {
      $('vault-backend-badge').textContent = available ? `${st.backend || 'active'} · :${uiPort}` : 'daemon stopped';
    }
    if ($('btn-vault-open-console')) {
      $('btn-vault-open-console').disabled = !available;
      $('btn-vault-open-console').textContent = pending > 0
        ? `Approve Now (${pending}) · :${uiPort}`
        : `Open Approval Console (:${uiPort})`;
    }

    const sbBadge = $('sb-vault-pending-badge');
    if (sbBadge) {
      sbBadge.textContent = String(pending);
      sbBadge.classList.toggle('hidden', pending === 0);
    }

    const pendingBanner = $('vault-pending-banner');
    if (pendingBanner) {
      if (pending > 0) {
        pendingBanner.className = 'status-banner warn mb-12';
        pendingBanner.textContent = '';
        const row = el('div', 'vault-pending-row');
        row.appendChild(el('span', 'status-banner-line', `${pending} file access request(s) waiting for your approval — caller is paused fail-closed until you approve or deny.`));
        const actions = el('div', 'toolbar-actions');
        const openBtn = el('button', 'btn btn-xs btn-primary', `Open Approval Console (:${uiPort})`);
        openBtn.type = 'button';
        openBtn.onclick = () => openVaultApprovalConsole();
        actions.appendChild(openBtn);
        const watchCmd = `${vaultCliPrefix()} vault watch`;
        const watchBtn = el('button', 'btn btn-xs', `Copy \`${watchCmd}\``);
        watchBtn.type = 'button';
        watchBtn.onclick = () => copyText(watchCmd, `Copied \`${watchCmd}\``);
        actions.appendChild(watchBtn);
        row.appendChild(actions);
        pendingBanner.appendChild(row);
      } else {
        pendingBanner.className = 'status-banner hidden mb-12';
        pendingBanner.textContent = '';
      }
    }

    const npBanner = $('vault-nopasswd-banner');
    if (npBanner) {
      if (payload && payload.nopasswd_sudo) {
        npBanner.className = 'status-banner warn mb-12';
        npBanner.textContent = 'Passwordless sudo detected in this environment: silent web-triggered elevation is disabled unless `--confirm-pin` is enabled. For containers like Glasscage, prefer Host/Sidecar Vault mode.';
      } else {
        npBanner.className = 'status-banner hidden mb-12';
      }
    }

    const offBanner = $('vault-offline-banner');
    if (offBanner) {
      if (!available) {
        offBanner.className = 'status-banner warn mb-12';
        offBanner.textContent = '';
        const row = el('div', 'vault-offline-row');
        const msg = el('span', '', 'File Vault daemon is not running (separate root/admin privilege plane). Protected 0700 / AEAD backing stores stay fail-closed while stopped.');
        row.appendChild(msg);

        const hintCmd = (payload && payload.cli_hint) || 'sudo gtap vault service install';
        const cmdWrap = el('div', 'vault-offline-cmd');
        cmdWrap.appendChild(el('code', '', hintCmd));
        const copyBtn = el('button', 'btn btn-xs', 'Copy');
        copyBtn.type = 'button';
        copyBtn.onclick = () => copyText(hintCmd, 'Command copied');
        cmdWrap.appendChild(copyBtn);
        if (payload && payload.ephemeral_hint) {
          cmdWrap.appendChild(el('span', 'subtle', 'or ephemeral:'));
          cmdWrap.appendChild(el('code', '', payload.ephemeral_hint));
        }
        row.appendChild(cmdWrap);
        offBanner.appendChild(row);
      } else {
        offBanner.className = 'status-banner hidden mb-12';
        offBanner.textContent = '';
      }
    }

    const tbody = $('vault-list-tbody');
    if (!tbody) return;
    tbody.textContent = '';
    if (!vaults.length) {
      const tr = document.createElement('tr');
      const td = el('td', 'subtle', 'No protected files or folders registered yet. Pick a file or folder above or run `gtap vault protect <path>`.');
      td.colSpan = 9;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const v of vaults) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', 'mono', v.id));
      tr.appendChild(el('td', '', v.name));
      tr.appendChild(el('td', '', v.target_kind === 'file' ? 'File' : 'Folder'));
      tr.appendChild(el('td', '', v.mode + (v.hide_names ? ' · hide-names' : '')));
      tr.appendChild(el('td', '', v.storage_backend === 'on_volume_aead' ? 'ChaCha20-Poly1305 AEAD' : 'Host 0700'));
      tr.appendChild(el('td', 'mono', v.fs_type || '-'));
      const stTd = el('td');
      stTd.appendChild(el('span', v.mounted ? 'badge badge-good' : 'badge badge-warn', v.mounted ? 'Mounted' : 'Locked'));
      tr.appendChild(stTd);
      tr.appendChild(el('td', 'mono', v.logical_path || v.mount_path));
      const actTd = el('td');
      const actRow = el('div', 'btn-row wrap');
      const unpBtn = el('button', 'btn btn-xs btn-danger-ghost', 'Unprotect');
      unpBtn.type = 'button';
      unpBtn.onclick = () => unprotectVaultById(v.id, v.name || v.id);
      actRow.appendChild(unpBtn);
      actTd.appendChild(actRow);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderVaultAuditTable() {
    const tbody = $('vault-audit-tbody');
    if (!tbody) return;
    const q = ($('vault-audit-search') ? $('vault-audit-search').value.trim().toLowerCase() : '');
    const outFilter = ($('vault-audit-outcome') ? $('vault-audit-outcome').value : '');
    const rows = vaultUiState.auditEntries.filter((e) => {
      if (outFilter && String(e.outcome || '').toLowerCase() !== outFilter) return false;
      if (!q) return true;
      const hay = `${e.vault_name} ${e.rel_path} ${e.caller_chain} ${e.exe_path || ''} ${(e.dlp_tags || []).join(' ')} ${e.actor} ${e.op}`.toLowerCase();
      return hay.includes(q);
    });
    tbody.textContent = '';
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = el('td', 'subtle', 'No matching File Vault audit events.');
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const a of rows.slice(0, 200)) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', 'mono', (a.timestamp || '').replace('T', ' ').slice(0, 19)));
      const outTd = el('td');
      const outLow = String(a.outcome || '').toLowerCase();
      const cls = (outLow === 'granted' || outLow === 'lease' || outLow === 'rule_allow') ? 'badge badge-good'
        : (outLow === 'denied' || outLow === 'rule_deny' || outLow === 'timeout') ? 'badge badge-crit' : 'badge';
      outTd.appendChild(el('span', cls, a.outcome));
      tr.appendChild(outTd);
      tr.appendChild(el('td', 'mono', a.op));
      tr.appendChild(el('td', 'mono', `${a.vault_name} / ${a.rel_path}`));
      const callerTd = el('td', 'mono');
      callerTd.appendChild(el('div', '', `${a.caller_chain} (pid=${a.caller_pid})`));
      if (a.exe_sha256) {
        callerTd.appendChild(el('span', 'cell-sub', `sha256:${a.exe_sha256.slice(0, 16)}... (${a.attribution || ''})`));
      }
      tr.appendChild(callerTd);
      const dlpTd = el('td');
      if (Array.isArray(a.dlp_tags) && a.dlp_tags.length) {
        a.dlp_tags.forEach((tag) => dlpTd.appendChild(el('span', 'badge badge-crit', tag)));
      } else {
        dlpTd.textContent = '-';
      }
      tr.appendChild(dlpTd);
      tr.appendChild(el('td', '', a.actor || '-'));
      tbody.appendChild(tr);
    }
  }

  function renderVaultRulesTable(payload) {
    const tbody = $('vault-rules-tbody');
    if (!tbody) return;
    const leases = Array.isArray(payload.leases) ? payload.leases : [];
    const rules = Array.isArray(payload.rules) ? payload.rules : [];
    tbody.textContent = '';
    if (!leases.length && !rules.length) {
      const tr = document.createElement('tr');
      const td = el('td', 'subtle', 'No active leases or persistent SHA-256 rules.');
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const l of leases) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', '', 'Lease (5m)'));
      tr.appendChild(el('td', 'mono', l.id));
      tr.appendChild(el('td', '', `ALLOW · ${l.op}`));
      tr.appendChild(el('td', 'mono', `${l.vault_name} / ${l.rel_path}`));
      tr.appendChild(el('td', 'mono', l.caller_chain));
      tr.appendChild(el('td', 'mono', `expires @ ${l.expires_at_epoch}`));
      tbody.appendChild(tr);
    }
    for (const r of rules) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', '', 'Persistent Rule'));
      tr.appendChild(el('td', 'mono', r.id));
      tr.appendChild(el('td', '', `${String(r.decision || '').toUpperCase()} · ${r.op}`));
      tr.appendChild(el('td', 'mono', r.rel_path));
      tr.appendChild(el('td', 'mono', r.exe_path));
      tr.appendChild(el('td', 'mono', `sha256:${(r.exe_sha256 || '').slice(0, 16)}...`));
      tbody.appendChild(tr);
    }
  }

  function resetVaultPickerFilter() {
    vaultUiState.pickerFilter = '';
    if ($('vault-picker-filter')) $('vault-picker-filter').value = '';
  }

  function updateVaultPickerNavButtons() {
    const upBtn = $('btn-vault-picker-up');
    if (upBtn) upBtn.disabled = !vaultUiState.pickerCrumbs.length;
  }

  function toggleVaultPickerExpand() {
    vaultUiState.pickerExpanded = !vaultUiState.pickerExpanded;
    const list = $('vault-picker-list');
    const btn = $('btn-vault-picker-expand');
    if (list) {
      list.style.height = '';
      list.classList.toggle('expanded', vaultUiState.pickerExpanded);
    }
    if (btn) {
      btn.textContent = vaultUiState.pickerExpanded ? 'Compact' : 'Expand';
    }
  }

  async function loadVaultPickerRoots() {
    vaultUiState.pickerCrumbs = [];
    vaultUiState.selectedItem = null;
    resetVaultPickerFilter();
    updateVaultPickerSelection();
    updateVaultPickerNavButtons();
    try {
      const res = await api('/api/vault/picker/roots');
      vaultUiState.pickerItems = (res && res.items) || [];
      renderVaultPickerItems(vaultUiState.pickerItems);
    } catch (e) {
      vaultUiState.pickerItems = [];
      const list = $('vault-picker-list');
      if (list) list.textContent = 'Picker unavailable: ' + e.message;
    }
  }

  async function openVaultPickerFolder(item) {
    try {
      const res = await api('/api/vault/picker/list?parent_uid=' + encodeURIComponent(item.uid));
      vaultUiState.pickerCrumbs.push({ uid: item.uid, label: item.label });
      vaultUiState.selectedItem = null;
      resetVaultPickerFilter();
      updateVaultPickerSelection();
      updateVaultPickerNavButtons();
      vaultUiState.pickerItems = (res && res.items) || [];
      renderVaultPickerItems(vaultUiState.pickerItems);
    } catch (e) {
      const box = $('vault-protect-result');
      if (box) {
        box.className = 'status-banner err mt-12';
        box.textContent = e.message;
      }
    }
  }

  async function navigateVaultPickerCrumb(index) {
    if (index < 0) {
      await loadVaultPickerRoots();
      return;
    }
    const target = vaultUiState.pickerCrumbs[index];
    if (!target) return;
    try {
      const res = await api('/api/vault/picker/list?parent_uid=' + encodeURIComponent(target.uid));
      vaultUiState.pickerCrumbs = vaultUiState.pickerCrumbs.slice(0, index + 1);
      vaultUiState.selectedItem = null;
      resetVaultPickerFilter();
      updateVaultPickerSelection();
      updateVaultPickerNavButtons();
      vaultUiState.pickerItems = (res && res.items) || [];
      renderVaultPickerItems(vaultUiState.pickerItems);
    } catch (e) {
      const box = $('vault-protect-result');
      if (box) {
        box.className = 'status-banner err mt-12';
        box.textContent = e.message;
      }
    }
  }

  async function navigateVaultPickerUp() {
    if (!vaultUiState.pickerCrumbs.length) return;
    if (vaultUiState.pickerCrumbs.length === 1) {
      await loadVaultPickerRoots();
      return;
    }
    await navigateVaultPickerCrumb(vaultUiState.pickerCrumbs.length - 2);
  }

  function updateVaultPickerSelection() {
    const sel = vaultUiState.selectedItem;
    const lbl = $('vault-picker-selected');
    const btn = $('btn-vault-protect-apply');
    if (lbl) {
      if (!sel) {
        lbl.textContent = 'Select a file or folder above (double-click a folder to browse)...';
      } else {
        const encHint = sel.will_encrypt_on_volume ? ' · auto AEAD encrypted' : '';
        lbl.textContent = `Selected [${sel.kind}] ${sel.label} (${sel.uid}, fs=${sel.fs_type}${encHint})`;
      }
    }
    if (btn) btn.disabled = !sel || !sel.can_protect || Boolean(sel.protected_vault_id);
  }

  function renderVaultPickerCrumbs() {
    const crumbs = $('vault-picker-crumbs');
    if (!crumbs) return;
    crumbs.textContent = '';
    const hasCrumbs = vaultUiState.pickerCrumbs.length > 0;
    const rootBtn = el('button', hasCrumbs ? 'vault-crumb-btn' : 'vault-crumb-btn active', 'Roots');
    rootBtn.type = 'button';
    if (hasCrumbs) rootBtn.onclick = () => navigateVaultPickerCrumb(-1);
    crumbs.appendChild(rootBtn);
    vaultUiState.pickerCrumbs.forEach((c, idx) => {
      crumbs.appendChild(el('span', 'vault-crumb-sep', '/'));
      const isLast = idx === vaultUiState.pickerCrumbs.length - 1;
      const btn = el('button', isLast ? 'vault-crumb-btn active' : 'vault-crumb-btn', c.label);
      btn.type = 'button';
      if (!isLast) btn.onclick = () => navigateVaultPickerCrumb(idx);
      crumbs.appendChild(btn);
    });
  }

  function renderVaultPickerItems(items) {
    renderVaultPickerCrumbs();
    updateVaultPickerNavButtons();
    const list = $('vault-picker-list');
    if (!list) return;
    list.textContent = '';
    const q = vaultUiState.pickerFilter.trim().toLowerCase();
    const filtered = q
      ? items.filter((it) => String(it.label || '').toLowerCase().includes(q) || String(it.uid || '').toLowerCase().includes(q))
      : items;
    if (!filtered.length) {
      list.appendChild(el('div', 'subtle', q ? 'No items match the current filter.' : 'Empty directory or no protectable items here.'));
      return;
    }
    for (const item of filtered) {
      const row = el('div', 'vault-picker-row');
      if (vaultUiState.selectedItem && vaultUiState.selectedItem.uid === item.uid) {
        row.classList.add('selected');
      }
      const left = el('div', 'vault-picker-left');
      const prefix = item.kind === 'folder' ? '[DIR] ' : '[FILE] ';
      left.appendChild(el('span', 'mono', prefix + item.label));
      if (item.protected_vault_id) {
        left.appendChild(el('span', 'badge badge-good', `Protected (${item.protected_vault_id})`));
      } else if (!item.can_protect) {
        left.appendChild(el('span', 'badge badge-warn', 'Volume root (open folder inside)'));
      } else if (item.will_encrypt_on_volume) {
        left.appendChild(el('span', 'badge badge-accent', `AEAD (${item.fs_type})`));
      }
      row.appendChild(left);

      const right = el('div', 'toolbar-actions');
      if (item.kind === 'file' && typeof item.size === 'number') {
        right.appendChild(el('span', 'mono vault-picker-size', fmtBytes(item.size)));
      }
      const uidPill = el('span', 'mono vault-picker-uid', item.uid.length > 13 ? item.uid.slice(0, 12) + '…' : item.uid);
      uidPill.title = item.uid;
      right.appendChild(uidPill);
      if (item.kind === 'folder') {
        const openBtn = el('button', 'btn btn-xs', 'Open');
        openBtn.type = 'button';
        openBtn.onclick = (ev) => {
          ev.stopPropagation();
          openVaultPickerFolder(item);
        };
        right.appendChild(openBtn);
        row.ondblclick = () => openVaultPickerFolder(item);
      }
      row.appendChild(right);

      row.onclick = () => {
        vaultUiState.selectedItem = item;
        list.querySelectorAll('.vault-picker-row').forEach((r) => r.classList.remove('selected'));
        row.classList.add('selected');
        updateVaultPickerSelection();
      };
      list.appendChild(row);
    }
  }

  async function submitVaultProtectByUid() {
    const sel = vaultUiState.selectedItem;
    const box = $('vault-protect-result');
    if (!sel || !box) return;
    const mode = $('vault-protect-mode') ? $('vault-protect-mode').value : 'rw';
    const hideNames = Boolean($('vault-protect-hide-names') && $('vault-protect-hide-names').checked);
    const forceEncrypted = Boolean($('vault-protect-encrypted') && $('vault-protect-encrypted').checked);

    box.className = 'status-banner mt-12';
    box.textContent = 'Requesting OS root/admin authorization...';
    try {
      const res = await api('/api/vault/protect', {
        method: 'POST',
        body: {
          target_uid: sel.uid,
          mode,
          hide_names: hideNames,
          force_encrypted: forceEncrypted,
        },
      });
      box.className = 'status-banner ok mt-12';
      box.textContent = `${res.message || 'Protected successfully'} (via ${res.elevated_via || 'elevated'})`;
      await refreshVaultView();
    } catch (e) {
      box.className = 'status-banner warn mt-12';
      box.textContent = e.message;
    }
  }

  wireEvents();
  bootstrap();
})();
