import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (relative) => readFile(path.join(root, relative), "utf8");
const [manifestText, html, css, js, config, mascot, mark] = await Promise.all([
  read("package.json"), read("website/index.html"), read("website/styles.css"),
  read("website/script.js"), read("website/site-config.js"),
  read("website/assets/batats-mascot.svg"), read("website/assets/batats-mark.svg")
]);
const manifest = JSON.parse(manifestText);
assert.match(manifest.version, /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/, "Package version must be valid SemVer.");
const releaseTag = "v" + manifest.version;
assert.match(html, /<html lang="en">/, "Document language is required.");
assert.match(html, /name="viewport"/, "Responsive viewport is required.");
assert.match(html, /name="description"/, "Search description is required.");
assert.match(html, /rel="canonical"/, "Canonical URL is required.");
assert.match(html, /<main id="main-content">/, "A main landmark is required.");
assert.match(html, /class="skip-link"/, "A keyboard skip link is required.");
assert.match(html, /aria-label="Primary navigation"/, "Primary navigation must be labelled.");
assert.match(html, /aria-controls="primary-navigation"/, "The menu toggle must identify its controlled region.");
assert.match(html, /aria-expanded="false"/, "The menu toggle must expose its initial state.");

assert.match(html, /src="\/assets\/batats-mascot\.svg"/, "The product hero must use the BATATS potato guardian.");
assert.match(mascot, /<title(?:\s+[^>]*)?>BATATS potato security guardian<\/title>/, "The mascot must identify the potato-first BATATS character.");
assert.match(mascot, /#C9915B|#B87949/, "The mascot must retain its russet potato skin palette.");
assert.match(mark, /#C9905C/, "The product mark must use the potato identity.");
assert.match(css, /--paper: #f6f4ec/, "The warm paper design system must remain in place.");
assert.ok(config.includes(`version: "${manifest.version}"`), "Site version must match package.json.");
assert.ok(config.includes(`tag: "${releaseTag}"`), "Site tag must match package.json.");
assert.match(config, /releases\/latest\/download\/BATATS\.vsix/, "Download must target the latest VSIX.");
assert.ok(config.includes(`releases/tag/${releaseTag}`), "Release notes must target the configured release tag.");
assert.match(js, /data-download/, "Download links must use central site config.");
assert.match(js, /data-release/, "Release links must use central site config.");
assert.match(js, /data-version/, "Version labels must use central site config.");
assert.match(js, /event\.key === "Escape"/, "The mobile menu must close on Escape.");
assert.match(js, /aria-expanded/, "Menu behavior must maintain ARIA state.");

for (const term of ["Python", "JavaScript / TypeScript", "Java", "Go", "Secret Detection", "OSV", "Terraform", "Kubernetes", "GitHub Actions", "Copilot Agent", "SecretStorage", "syntax validation", "SARIF 2.1.0"]) {
  assert.ok(html.toLowerCase().includes(term.toLowerCase()), "Missing shipped capability: " + term);
}
for (const count of ["20 RULES", "6 RULES", "7 RULES"]) {
  assert.ok(html.includes(count), "Missing language rule count: " + count);
}
assert.match(html, /40/, "The combined SAST rule inventory must be documented.");
assert.match(html, /explicitly approve/, "Fix application must require explicit approval.");
assert.match(html, /never executed/, "AI-generated code execution boundary must be documented.");
assert.match(html, /not type checking/, "Syntax-only validator limitations must be documented.");
assert.doesNotMatch(html, /Python-focused|Python file only|V1\.0|20 Python security rules only/i, "Outdated V1 or Python-only marketing must not ship.");

const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((match) => match[1]);
assert.equal(new Set(ids).size, ids.length, "HTML IDs must be unique.");
const idSet = new Set(ids);
for (const match of html.matchAll(/\shref="#([^"]+)"/g)) {
  assert.ok(idSet.has(match[1]), "Broken in-page anchor: #" + match[1]);
}
for (const match of html.matchAll(/<img\b[^>]*>/g)) {
  assert.match(match[0], /\balt=/, "Every image must declare alt text.");
}
for (const match of html.matchAll(/<a\b[^>]*target="_blank"[^>]*>/g)) {
  assert.match(match[0], /rel="[^"]*noopener[^"]*"/, "New-tab links must use rel=noopener.");
}
assert.match(css, /@media \(max-width: 650px\)/, "A mobile layout breakpoint is required.");
assert.match(css, /@media \(prefers-reduced-motion: reduce\)/, "Reduced-motion preferences must be honored.");
assert.match(css, /:focus-visible/, "Keyboard focus must be visible.");
console.log("BATATS website acceptance passed: V2 content, release links, responsive layout, landmarks, navigation, anchors and privacy boundaries.");
