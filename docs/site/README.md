# Glasstap Project Site (`docs/site/`)

Static, 100% offline project site for Glasstap, deployed to GitHub Pages via `.github/workflows/pages.yml`.

## Offline & Security Guarantees

- Self-hosted fonts (`assets/fonts/`, SIL OFL 1.1) and local SVG logo (`assets/logo.svg`).
- Product screenshots in `assets/screenshots/` are copies of `docs/screenshots/`. When you refresh the screenshots, copy them here too (`cp docs/screenshots/*.png docs/site/assets/screenshots/`) and regenerate `assets/social-preview.png` (1200x630 card: wordmark, headline and a crop of `01-live-traffic.png`).
- Copy rule: no port numbers, file paths or internal identifiers in landing-page text. Point to `gtap doctor` and the README instead, so the page does not go stale when defaults change.
- Zero external scripts, stylesheets, fonts, images, or analytics.
- Strict Content-Security-Policy (`default-src 'none'`, `frame-src 'self'` for the local preview modal).
- Safe DOM rendering (`document.createElement` / `textContent` only) in `site.js`, `tui.js`, and `preview-demo/demo.js`.

## Local Preview

```bash
python3 -m http.server 41980 --bind 127.0.0.1 --directory docs/site
```
