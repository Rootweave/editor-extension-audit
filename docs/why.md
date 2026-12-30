# Why: auditing the npm packages inside installed editor extensions

Status: started 2026-12-30 (not released).

## Who needs it, how I know

Every developer with VS Code-family editors (VS Code, Cursor, Windsurf, VSCodium, code-server, Gitpod/Codespaces
images), and the security teams that inventory developer machines. Extensions are JavaScript running with the user's
rights; they bundle npm packages.
- NDSS 2024 (VS Code extension ecosystem study): 9,710 extensions depend on npm packages with critical advisories.
- Trivy discussion #6112 asks for CVE detection in VS Code extensions; Trivy checks dependency files only.
- Measured (2026-12-30, Open VSX top 60 by downloads, exact versions from the files only): 6 of 56 readable extensions
  contain npm package versions with OSV advisories; 19 inline npm packages into their bundles, which package.json-based
  tools cannot see.

## What exists today

- SusCode (OSLabs): reads each extension's package.json dependencies against OSV; inlined packages are invisible.
- extaudit: heuristic risk rules (dependency counts, permissions), not version-level advisories.
- Trail of Bits vsix-audit, ShieldX, MUAD'DIB: malicious-code and risk scanning, not inlined dependency versions.
- Socket (commercial): scans marketplace and Open VSX extensions; not open, account needed.
- npm audit / osv-scanner on an extension folder: only package.json/lockfile; most extensions publish no lockfile in
  the .vsix and inline their dependencies.

## Advantage to build

1. Inlined packages with exact versions (inlined-dependency-audit's detection: bundler comments, sourcemaps, versioned
   paths, the extension repository's lockfile at its version tag, module comparison, optional fingerprints).
2. Installed-extension discovery across editors and platforms (extension folders, `extensions.json`, remote servers).
3. Remedies: does the newest version on the Marketplace / Open VSX still ship an affected copy?
4. Output for inventories: text, JSON, CycloneDX (one component per extension with nested packages).
