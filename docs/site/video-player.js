/* Reusable streaming video player window (modal + standalone player.html).
   Zero external requests on page load: the <video> stream only connects when
   the user clicks play / opens the window. Safe DOM APIs only. */
(function () {
  "use strict";

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function requestFull(node) {
    var fn = node.requestFullscreen || node.webkitRequestFullscreen || node.msRequestFullscreen;
    if (fn) {
      try { return fn.call(node); } catch (e) { /* ignore */ }
    }
    if (node.tagName === "VIDEO" && typeof node.webkitEnterFullscreen === "function") {
      try { node.webkitEnterFullscreen(); } catch (e) { /* ignore */ }
    }
    return null;
  }

  function buildPlayerWindow(cfg, opts) {
    var isStandalone = !!(opts && opts.standalone);
    var win = el("div", "win vid-win");
    if (!isStandalone) {
      win.setAttribute("role", "dialog");
      win.setAttribute("aria-modal", "true");
      win.setAttribute("aria-label", cfg.title || "Explainer video");
    }

    var bar = el("div", "win-bar");
    var id = el("div", "win-id");
    id.appendChild(el("span", "win-dot"));
    id.appendChild(el("span", "win-title", cfg.title || "Explainer video"));
    if (cfg.sub) id.appendChild(el("span", "win-address", cfg.sub));
    bar.appendChild(id);

    var tools = el("div", "win-tools");

    var fullBtn = el("button", "win-btn", "Full screen");
    fullBtn.type = "button";
    tools.appendChild(fullBtn);

    if (!isStandalone && cfg.page) {
      var tabLink = el("a", "win-btn win-btn-accent vid-win-bar-btn", "Open in new tab");
      tabLink.href = cfg.page;
      tabLink.target = "_blank";
      tabLink.rel = "noopener";
      tools.appendChild(tabLink);
    }

    if (!isStandalone && opts && typeof opts.onClose === "function") {
      var closeBtn = el("button", "win-btn win-close", "\u00d7");
      closeBtn.type = "button";
      closeBtn.setAttribute("aria-label", "Close video player");
      closeBtn.addEventListener("click", opts.onClose);
      tools.appendChild(closeBtn);
    }
    bar.appendChild(tools);
    win.appendChild(bar);

    var stage = el("div", "vid-stage");
    var video = document.createElement("video");
    video.className = "vid-el";
    video.controls = true;
    video.playsInline = true;
    video.preload = isStandalone ? "metadata" : "auto";
    if (cfg.poster) video.poster = cfg.poster;
    video.src = cfg.src;

    var errBox = el("div", "vid-err");
    errBox.hidden = true;
    errBox.appendChild(el("p", "", "Video stream could not load in this browser."));
    var fallback = el("a", "btn btn-line", "Download MP4 directly");
    fallback.href = cfg.src;
    fallback.rel = "noopener";
    errBox.appendChild(fallback);

    video.addEventListener("error", function () { errBox.hidden = false; });
    stage.appendChild(video);
    stage.appendChild(errBox);
    win.appendChild(stage);

    fullBtn.addEventListener("click", function () {
      requestFull(video.readyState >= 1 ? video : stage);
    });

    var foot = el("div", "vid-foot");
    foot.appendChild(el("span", "", cfg.note || "Streams directly via HTTP byte ranges \u2014 no download required."));
    var links = el("div", "vid-foot-links");
    if (cfg.srt) {
      var srtLink = el("a", "", "Captions (.srt)");
      srtLink.href = cfg.srt;
      srtLink.rel = "noopener";
      links.appendChild(srtLink);
    }
    if (cfg.guide) {
      var guideLink = el("a", "", "How this video was built");
      guideLink.href = cfg.guide;
      guideLink.rel = "noopener";
      links.appendChild(guideLink);
    }
    var dlLink = el("a", "", "Download MP4");
    dlLink.href = cfg.src;
    dlLink.rel = "noopener";
    links.appendChild(dlLink);
    foot.appendChild(links);
    win.appendChild(foot);

    return { win: win, video: video };
  }

  function readConfig(node) {
    return {
      src: node.getAttribute("data-video-src") || "",
      title: node.getAttribute("data-video-title") || "Explainer video",
      sub: node.getAttribute("data-video-sub") || "",
      poster: node.getAttribute("data-video-poster") || "",
      srt: node.getAttribute("data-video-srt") || "",
      guide: node.getAttribute("data-video-guide") || "",
      page: node.getAttribute("data-video-page") || "",
      note: node.getAttribute("data-video-note") || ""
    };
  }

  var openRef = null;

  function closeModal() {
    if (!openRef) return;
    var r = openRef;
    openRef = null;
    try { r.video.pause(); r.video.removeAttribute("src"); r.video.load(); } catch (e) { /* ignore */ }
    document.removeEventListener("keydown", r.onKey, true);
    r.overlay.remove();
    document.body.classList.remove("has-window");
    if (r.opener && typeof r.opener.focus === "function") r.opener.focus();
  }

  function openModal(cfg, opener) {
    closeModal();
    var overlay = el("div", "vid-modal");
    var built = buildPlayerWindow(cfg, { standalone: false, onClose: closeModal });
    overlay.appendChild(built.win);
    overlay.addEventListener("click", function (ev) {
      if (ev.target === overlay) closeModal();
    });
    function onKey(ev) {
      if (ev.key === "Escape") { ev.preventDefault(); closeModal(); }
    }
    document.addEventListener("keydown", onKey, true);
    document.body.appendChild(overlay);
    document.body.classList.add("has-window");
    openRef = { overlay: overlay, video: built.video, onKey: onKey, opener: opener || null };

    var p = built.video.play();
    if (p && typeof p.catch === "function") p.catch(function () { /* autoplay may require tap */ });
    var closeBtn = built.win.querySelector(".win-close");
    if (closeBtn) closeBtn.focus();
  }

  /* 1. Wire modal triggers ([data-open-video]) */
  Array.prototype.forEach.call(document.querySelectorAll("[data-open-video]"), function (trigger) {
    trigger.addEventListener("click", function (ev) {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
      var cfg = readConfig(trigger);
      if (!cfg.src) return;
      ev.preventDefault();
      openModal(cfg, trigger);
    });
  });

  /* 2. Mount standalone full-size player (player.html) */
  var mount = document.getElementById("video-player-mount");
  if (mount) {
    var mCfg = readConfig(mount);
    if (mCfg.src) {
      var mBuilt = buildPlayerWindow(mCfg, { standalone: true });
      mount.appendChild(mBuilt.win);
    }
  }
})();
