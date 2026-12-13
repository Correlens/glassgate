# Glassgate Project Site (`docs/site/`)

Static, 100% offline project site for Glassgate, deployed to GitHub Pages via `.github/workflows/pages.yml`.

## Offline & Security Guarantees

- Self-hosted fonts (`assets/fonts/`, SIL OFL 1.1) and local SVG logo (`assets/logo.svg`).
- Zero external scripts, stylesheets, fonts, images, or analytics.
- Strict Content-Security-Policy (`default-src 'none'`, `frame-src 'self'` for the local preview modal).
- Safe DOM rendering (`document.createElement` / `textContent` only) in `site.js`, `tui.js`, and `preview-demo/demo.js`.

## Local Preview

```bash
python3 -m http.server 41980 --bind 127.0.0.1 --directory docs/site
```
