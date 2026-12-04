# BATATS V2 product website

A responsive, static product website for BATATS V2. The site has no build step, package manager or runtime framework; Vercel serves the files from this directory.

## Design system

The site uses a warm paper and forest-green palette, with russet potato tones as a restrained identity accent. The potato guardian is an original BATATS brand asset and is used consistently with the potato mark. Responsive layouts cover desktop, tablet and mobile, with keyboard navigation, visible focus states and reduced-motion support.

## Deployment

The Vercel project is connected to this repository with \`website/\` as its root directory. Changes merged into \`main\` are deployed through the existing Git integration. Verify the production deployment and canonical domain after each website update.

## Product content

The page documents the shipped V2 scope:
- 40 SAST rules across Python, JavaScript/TypeScript, Java and Go.
- Local Secret Detection and Infrastructure Security checks.
- Consent-gated exact-pinned PyPI/npm checks through OSV.
- Copilot Agent read-only tools, with separately confirmed source-context retrieval.
- The developer-approved multi-language AI fix lifecycle and its syntax-only limits.
- Local reports, baselines and the GitHub Security Gate.

## Release and download links

The primary download target is the latest published VSIX:

https://github.com/abdelrahmanelharouny/Batats/releases/latest/download/BATATS.vsix

The site config pins the V2.0.0 release-notes link. The release pipeline must publish the matching VSIX before the website download CTA is considered verified.

## Validation

Run \`npm run test:website\` from the repository root. The dependency-free test checks the V2 version config, product claims, internal anchors, image alternatives, external-link safety, responsive and reduced-motion styles, and download/release destinations.

## Files

- \`index.html\` — semantic landing page and product coverage.
- \`styles.css\` — responsive warm/forest visual system and reduced-motion support.
- \`script.js\` — versioned destinations and accessible navigation behavior.
- \`site-config.js\` — canonical repository, version, download URL and release URL.
- \`assets/\` — BATATS potato mark, mascot and background pattern.
