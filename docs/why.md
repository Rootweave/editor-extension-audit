# Why: auditing the npm packages inside installed editor extensions

Status: started 2026-12-30; first release 0.1.0 on 2026-12-31.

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
3. Remedies: does the newest version on Open VSX still ship (or inline) an affected copy? (Not the Marketplace: its terms
   limit the use of its offerings to Microsoft's products.)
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
tool reports them through inlined-dependency-audit's detection (wired in 2026-12-31).

## Versions from the extension repositories' lockfiles (2026-12-31, scripts/measure-lockfile.mjs)

The 40 of those extensions whose bundles name packages without versions (2,247 inlined packages): with release tags
`v<version>`/`<version>` at the repository root on GitHub, 1,238 got exact versions; tags found by name in git's ref
advertisement (v1.142.0-vsix, release-v0.32.3, amazonq/v2.13.0, extensions-110.4.0), the extension's folder in its
repository (vscode-go keeps it in extension/) and gitlab.com raise that to 1,433; findings 53 -> 58.

Lesson (precision): a lockfile describes the extension's own build. GitLab Workflow copies a prebuilt language-server
bundle from a dependency; its lockfile pins cross-spawn 7.0.6 (affected), but the bundled code matches 7.1.2 (fixed)
by fingerprints. So versions from a lockfile are checked against the code by default (lockfile version vs. nearby
releases, the search extending while the best match is at its edge): of 20 such findings, 9 confirmed, 2 closer to
another release (1 refuted), 9 cannot be told (packages partly bundled); and 1 finding added (protobufjs: lockfile 7.6.6,
code 7.5.5, affected).

## The top 200 with the tool (2026-12-31, scripts/measure-top.mjs, docs/measurements/openvsx-top200-tool-2026-12-31.jsonl)

Same extension versions as on 2026-12-30: 46 of 194 readable (24%) contain npm package versions with advisories (14
ship 65 copies, 33 inline 110), 2 more with all-affected candidate sets; 1 finding refuted by the version check.

## With --deep (2026-12-31, docs/measurements/openvsx-top200-deep-2026-12-31.jsonl)

Inlined packages named without any version, if they have OSV advisories at all, compared by fingerprints with their
releases around the advisories' ranges: 56 of 194 (29%) contain vulnerable npm package versions; 49 more findings in
13 extensions, 10 of which had none. Versions found this way are the best match among the releases compared.

## CI use: recommended extensions

`recommended [DIR]` audits the extensions a repository recommends in `.vscode/extensions.json` (newest stable version
from Open VSX), so a project can check in CI that the setup it recommends to contributors does not ship known-vulnerable
npm packages. Extensions only on the Microsoft Marketplace are reported as not audited (its terms).
