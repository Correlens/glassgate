# Glasstap logo kit

The mark is a **G with a tap on its line**: a dark ring with a green line of
outbound traffic passing through it, and a dot where it is inspected.
Two colours, no gradients, no effects. It stays legible at 16 px.

| File | Use |
|---|---|
| `logo.svg` | Default mark. Ring uses `currentColor`, so it follows the surrounding text colour in light or dark UI. |
| `logo-light.svg` / `logo-dark.svg` | Fixed-colour marks for places that do not inherit colour (README, slides, badges). |
| `logo-mono.svg` | Single colour (currentColor) for print, stamps, monochrome contexts. |
| `logo-wordmark.svg`, `-light.svg`, `-dark.svg` | Horizontal lockup. The wordmark is Bricolage Grotesque Bold converted to outlines, so no font is needed. |
| `favicon.svg` | Browser tab icon; switches colours automatically with `prefers-color-scheme`. |
| `app-icon.svg`, `app-icon-512.png`, `apple-touch-icon.png` | Rounded dark tile for home screens, GitHub org/social avatars, Discord. |
| `favicon-16.png`, `favicon-32.png`, `logo-256.png` | Raster fallbacks. |

## Colours

| Role | Light UI | Dark UI |
|---|---|---|
| Ring | `#15171c` | `#ecedf0` |
| Traffic + dot (accent) | `#0f6b3f` | `#4cc38a` |

## Rules

- Clear space: at least the width of the ring stroke on every side.
- Minimum size: 16 px for the mark, 110 px wide for the lockup.
- Do not add the old translucent fills, shadows or outlines; do not recolour the accent outside the two greens above.
- GitHub README: `<img src="docs/site/assets/logo.svg" width="48">` renders fine on both GitHub themes because of `currentColor`.

## Name change

The product was renamed from Glassgate to Glasstap in January 2027. The mark did not change: the green line is the traffic, the dot where it meets the ring is the tap, the point where you can see it. Only the wordmarks were regenerated.
