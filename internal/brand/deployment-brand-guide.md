# BESA Brand Identity

Status: local V2 identity candidate. Existing `site/logo.svg`, `site/favicon.svg`, `docs/logo.svg`, and `docs/favicon.svg` are retained unchanged pending founder approval.

## The Four Marks

- **Primary — `besa-primary.svg`:** horizontal gate symbol and wordmark. Use for the site hero, presentations, and document covers.
- **Secondary — `besa-secondary.svg`:** centered, stacked lockup. Use for portrait layouts, integration covers, and square compositions.
- **Simplified — `besa-simplified.svg`:** wordmark only. Use in compact navigation, footers, and interfaces where the symbol is already nearby.
- **Submark — `besa-submark.svg`:** standalone gate symbol. Use for favicons, avatars, app icons, diagrams, and small technical surfaces. The design is tested down to 16 px.

Each has an `-on-dark.svg` counterpart where a light mark is required. `besa-submark-mono.svg` is the one-ink option for approved light backgrounds. `besa-favicon.svg` and `besa-open-graph.svg` are dedicated exports, not alternative identities.

## Construction and Clear Space

The mark preserves BESA's established hexagonal boundary, incoming action path, and vertical execution gate. The 64-unit symbol uses a 4-unit clear-space module. Keep at least 4 units of clear space around the submark and 8 units around a complete lockup. Do not crop or place other shapes inside this area.

Minimum on-screen sizes: primary 160 px wide; secondary 96 px wide; simplified 72 px wide; submark 16 px square. For print, keep the primary at least 32 mm wide and the submark at least 5 mm square. Use a larger size when process or reproduction quality is uncertain.

## Color and Type

Approved palette, preserved from the existing BESA system:

| Token | Value | Use |
| --- | --- | --- |
| Forest | `#1B3A2D` | Authority mark and text on light surfaces |
| Canopy | `#2E6B4F` | Secondary emphasis |
| Sage | `#A8D5B5` | Mark on Forest or Charcoal |
| Paper | `#F5F8F3` | Light background |
| Charcoal | `#202624` | Dark background |

Use the standard logo on Paper, white, or other quiet light neutrals; use the `-on-dark` file on Forest or Charcoal. The monochrome asset is for one-ink reproduction on Paper. Do not put Forest artwork on Forest or Sage artwork on Paper when contrast is insufficient.

The wordmark uses the system serif stack `Iowan Old Style, Palatino Linotype, Georgia, serif`; website interface typography remains the existing system sans stack. No font files or network font services are required.

## Do / Do Not

- Do preserve the supplied proportions and use the matching light/dark asset.
- Do use the simplified wordmark when another nearby component already supplies the submark.
- Do not stretch, rotate, outline, add shadows, gradients, glow, bevels, or extra strokes.
- Do not replace the Forest/Canopy/Sage palette, redraw the gate, or combine the logo with a regulatory authority's mark.
- Do not use the symbol to imply regulator approval, certification, or legal compliance.

## Files and Exports

Canonical sources live in `brand/assets/`. `scripts/sync-brand-assets.mjs` copies the fixed asset allowlist to `site/brand/` and `docs/brand/`; generated copies are byte-identical. SVGs are self-contained, have no scripts, embedded fonts, or external references, and remain transparent except for the dedicated Open Graph composition. The Open Graph canvas is 1200 x 630. The favicon and avatar source is the 64 x 64 submark. Production PNG exports are in `brand/exports/png/`: primary and secondary light/dark lockups, simplified light/dark wordmarks, the 1200 x 630 Open Graph image, and color, dark, and monochrome submarks at 16, 24, 32, 48, 64, 128, 256, and 512 px. All were rendered as transparent RGBA PNGs with `@resvg/resvg-js` 2.6.2 in a temporary tool environment; the renderer is not a BESA runtime or package dependency. SVG remains the canonical scalable source.

The showcase is `site/brand.html`. It displays each variation on light/dark surfaces and renders the submark at 16, 24, 32, 48, 64, 128, 256, and 512 px. Existing original logos remain available until founder approval.
