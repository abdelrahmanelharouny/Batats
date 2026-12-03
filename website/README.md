# BATATS product website

Static, responsive product website for BATATS. No build step or runtime dependencies are required.

## Deploy

The Vercel project is linked to this repository with `website` as its root directory. Pushes to `main` deploy the site automatically.

## Brand assets

- `assets/batats-mark.svg` — compact potato guardian mark for the header and favicon.
- `assets/batats-mascot.png` — full-colour mascot used in the hero.
- `assets/potato-pattern.svg` — subtle repeating potato-outline background.

The extension uses `media/batats-icon.png` for its Marketplace icon and `media/batats.svg` for the theme-aware Activity Bar glyph.

## Download link

The Download buttons target the latest published GitHub Release asset:

`https://github.com/abdelrahmanelharouny/Batats/releases/latest/download/BATATS.vsix`

Version releases are built and published by GitHub Actions from version tags.

## Files

- `index.html` — landing page.
- `styles.css` — responsive visual system and potato brand layer.
- `script.js` — navigation and download-link behavior.
- `site-config.js` — canonical repository and release URL.
