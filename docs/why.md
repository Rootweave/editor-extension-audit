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

## Shipped packages in the top 200 (2026-12-30, scripts/measure-shipped.mjs, docs/measurements/openvsx-top200-shipped-2026-12-30.jsonl)

The 200 most-downloaded Open VSX extensions, read with this package's readVsix (194 readable, 6 over 150 MB skipped):
39 ship npm packages in node_modules, and 14 of them ship versions with OSV advisories - 62 such copies, e.g. Live
Server 5.7.10 (19: follow-redirects, js-yaml, braces, ajv...), Auto Run Command (11), NuGet Package Manager (8: debug
2.2.0, semver 5.0.3...), PHP Debug (5: @xmldom/xmldom 0.9.10, minimatch...), EditorConfig (3), Code Runner (3),
Kubernetes Tools (cross-spawn 7.0.6), Console Ninja (ws 8.8.1). Inlined packages come on top (19 of the top 60 inline
some; not counted here).

## Inlined packages in the top 200 (2026-12-30, scripts/measure-openvsx.mjs, docs/measurements/openvsx-top200-inlined-2026-12-30.jsonl)

inlined-dependency-audit's exact sources (bundler comments, sourcemaps, versioned paths, banners; no upstream
lockfile yet) on the 194 readable extensions of the Open VSX top 200: 71 name inlined npm packages, 39 with exact
versions, 27 inline versions with OSV advisories (dompurify in Quarto, GitLab Workflow, Continue, Markdown Preview
Enhanced, Mermaid, SQLite Viewer...; @babel/core in Tailwind CSS IntelliSense, Prisma, GraphQL, Cline; @modelcontextprotocol/sdk
in Roo Code and Kimi Code; minimatch/semver in basedpyright, Red Hat Ansible). With the shipped packages: 40 of 194
(21%) contain npm package versions with advisories. Inlined packages are what package.json-based tools cannot see; this
tool reports them once it uses inlined-dependency-audit's detection.
