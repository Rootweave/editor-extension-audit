# editor-extension-audit

Version 0.1.0, the first release: the command-line interface, the JSON
output and the library API may still change.

Editor extensions (VS Code, Cursor, Windsurf, VSCodium, Positron,
code-server) run with your user's rights, and most are JavaScript that
bundles npm packages: some ship them in `node_modules/`, many inline them
into a minified `dist/`. No scanner in your projects sees those packages, and
the editors do not report known vulnerabilities in them.

editor-extension-audit lists the npm packages inside the extensions installed
on a machine (or inside `.vsix` files), with their versions and OSV
advisories, and says whether the newest version on Open VSX still has them.

## Usage

Node.js 22 or later. Run it with npx (nothing to install), or install it
globally: `npm install -g @rootweave/editor-extension-audit`.

```
npx @rootweave/editor-extension-audit [--home DIR] [--json]      # installed extensions: shipped and inlined npm packages with OSV advisories
npx @rootweave/editor-extension-audit list                       # installed extensions of VS Code, Cursor, Windsurf, VSCodium, servers
npx @rootweave/editor-extension-audit vsix FILE.vsix... [--json] # the same for .vsix files (read without unpacking)
npx @rootweave/editor-extension-audit recommended [DIR]          # the extensions a project recommends (from Open VSX)
npx @rootweave/editor-extension-audit --extensions-dir DIR       # one extensions folder only (an editor's --extensions-dir)
npx @rootweave/editor-extension-audit [vsix FILE...] --cyclonedx # CycloneDX 1.6 SBOM: extensions with their npm packages nested
npx @rootweave/editor-extension-audit --no-remedy                # without the Open VSX lookup of newer versions
npx @rootweave/editor-extension-audit --no-version-check         # without the fingerprint check of versions from lockfiles
npx @rootweave/editor-extension-audit --deep                     # also look for versions of inlined packages named without any (slow)
```

In CI, for the extensions a repository recommends (GitHub Actions step; exit
status 1 when a recommended extension ships or inlines a vulnerable package):

```yaml
- run: npx --yes @rootweave/editor-extension-audit@0.1.0 recommended .
```

From a checkout: `npm ci && npm run build`, then `node dist/cli.js`.

Example (Tailwind CSS IntelliSense 0.16.0 and Quarto 1.142.0 from Open VSX,
2026-12-31, `--no-remedy`):

```
vscode: bradlc.vscode-tailwindcss@0.16.0
  @babel/core@7.26.0 (inlined in dist/tailwindServer.js): GHSA-4x5r-pxfx-6jf8
  @babel/core@7.28.4 (inlined in dist/tailwindServer.js): GHSA-4x5r-pxfx-6jf8
  semver@6.3.1 (inlined in dist/tailwindServer.js): GHSA-rfgr-cjwv-66j6
vscode: quarto.quarto@1.142.0
  dompurify@3.4.12 (inlined in assets/www/diagram/mermaid.min.js): GHSA-55q2-fjhq-7xh7, GHSA-6688-9rhm-gjv2, ...
  dompurify@3.4.16 (inlined in out/markdownit/mermaid.core-CTRE7Bio.js): GHSA-c6gr-qvv4-5v3f, ...
  es-toolkit@1.52.0 (inlined in out/markdownit/blockDiagram-I7D4REHJ-C80lcBD_.js; version from the repository lockfile, not confirmed by its code): GHSA-mc5p-3gj7-h877
2 extensions; 2 ship or inline npm packages with advisories.
```

Exit status: 0 nothing found, 1 findings, 2 the audit is incomplete (an
advisory, lockfile or tag lookup failed, or a `.vsix` file could not be
read). Files inside an extension that could not be read, or were too large,
are listed as warnings.

## What it finds

**Installed extensions.** The folders of VS Code, Insiders, Cursor, Windsurf,
VSCodium, Positron, OpenVSCode Server and their remote servers (also
Codespaces), and the folder that `VSCODE_EXTENSIONS` (else `VSCODE_PORTABLE`,
for portable installs) names, as VS Code reads them (not with `--home`);
`extensions.json` where the editor keeps it; folders marked obsolete are
skipped. Extensions installed in WSL or on an SSH host live on that machine
(in `~/.vscode-server/extensions` and the like): run the tool there, or point
`--extensions-dir` at the folder (from Windows, for example
`\\wsl.localhost\Ubuntu\home\USER\.vscode-server\extensions`).

**Recommended extensions.** `recommended [DIR]` reads the extensions a
project recommends (`.vscode/extensions.json` and `*.code-workspace` files;
comments allowed) and audits
the newest stable version of each from Open VSX - for CI, or before adopting
a project's setup. A file that cannot be read as a list of recommendations is
an error (exit 2), not an empty list. Extensions only on Microsoft's Marketplace are listed as
not audited (they are not downloaded from there).

**Shipped packages.** Every `node_modules` in an extension (also `server/`
and `client/`), without following symbolic links.

**Inlined packages**, bundled into the extension's own files, through
[inlined-dependency-audit](https://github.com/Rootweave/inlined-dependency-audit)'s
detection (bundler comments, sourcemaps, versioned paths, license banners).
It is a dependency of this package (if it is missing, inlined packages are not
looked for, and the output says so). By the measurements below, inlined
packages are the larger part.

**Versions from the extension's repository.** Most bundles name packages
without versions. Their versions then come from the lockfile in the
extension's repository (GitHub or gitlab.com) at the release: the release tag
is found by name (`v1.2.3`, `1.2.3`, `v1.2.3-vsix`, `release-v1.2.3`,
`amazonq/v1.2.3`; tags of other packages in the repository and pre-release
tags are not used), and the extension's folder in the repository
(`extension/`, `client/`, `packages/NAME`, ...) when the root is not the
extension. A package with several versions in that lockfile is reported only
when every one of them is affected.

**Version check.** A lockfile describes the extension's own build; a bundle
the extension copies in prebuilt from a dependency (a language server, for
example) may hold another version. So versions from a lockfile are checked
against the bundle's code (code fingerprints): the lockfile's version and up
to 5 releases on each side of it in its major line are downloaded from npm
and compared, further while the best match is at the edge. A finding then
says whether the code confirms its version (no other release matches as
well), matches another release better
(the finding is then about that release and its advisories, and names the
lockfile's version), or cannot tell. A finding whose code
matches a release without any advisories better is still listed, but does
not count for the exit status, the remedy or the CycloneDX vulnerabilities;
a package whose lockfile version has no advisories but whose code matches an
affected nearby release better becomes a finding. Example: GitLab Workflow
7.11.1's language server bundle; the extension's lockfile pins cross-spawn
7.0.6 (affected), but the bundled code matches 7.1.2 (44 of 59 fingerprints;
7.0.6: 27 of 49), which is fixed.

**`--deep`.** Inlined packages named without any version and without a
lockfile entry, if the package has OSV advisories at all, are compared by
code fingerprints with its releases around its advisories' ranges (the
release before each range, its first and last affected releases, its fix)
and the newest release of each major line, at most 24. A finding is added
only when every release that matches about as well as the best has the
advisory; the finding lists those releases. This downloads up to 24 tarballs
per such package and can take minutes for extensions that inline hundreds of
packages (GitLab Workflow 7.11.1 and Continue 2.1.0 together: under 4 minutes, 20
findings added, e.g. node-forge 1.4.0 in Continue, about as close: 1.3.2,
1.3.3). The release between two candidates is not compared, so a version
found this way is the best match among the releases compared (the closest
candidate, then refined among the releases of its major line), not proven
exact. Releases published after the extension version (Open VSX's date) are
not compared, here and in the version check. Checked against the extensions'
lockfiles at their release dates: Auto Rename Tag 0.1.10 (semver 7.3.5),
Markdown All in One 3.6.2 (linkify-it 4.0.1), Tabnine 3.346.8
(follow-redirects 1.15.3) - all three exact.

**Remedies.** For each extension with findings, the newest stable version on
Open VSX for the installed build's platform (a pre-release only if the
installed one is; for `.vsix` files both come from `extension.vsixmanifest`): each finding is fixed there (a copy without advisories),
no longer there, still affected (a copy with one of the same advisories), has
other advisories, or cannot be told (the newer files name the package without
a version, name nothing at all, or could not all be read). Packages are looked for in both its
`node_modules` and its bundles. Extensions only on Microsoft's Marketplace get
no remedy (its terms limit the use of its offerings to Microsoft's products).

**Output.** Text, JSON, and CycloneDX 1.6 (one component per extension, its
npm packages nested, advisories as vulnerabilities). osv-scanner 2 (`scan
source -L`) reads the CycloneDX output: it reports the same 19 packages for
Live Server 5.7.10.

## Limits

- A package inlined without its name anywhere in the files is not seen.
- A package named without a version stays unchecked when the repository has
  no tag for the release or no lockfile (or is on another host); the text
  output counts them.
- The version check cannot tell for packages of which a bundle holds only a
  small part.
- Files larger than 64 MB (some sourcemaps) are not read; at most 256 MB of
  code per extension.
- Advisories are OSV's for npm; vulnerabilities in the extensions' own code
  are not in scope.

## Measurements

**The 200 most-downloaded Open VSX extensions, audited with this tool**
(2026-12-31, `scripts/measure-top.mjs`, the same extension versions as the
measurements of 2026-12-30 below; inlined-dependency-audit's detection, the
version check, no remedies;
`docs/measurements/openvsx-top200-tool-2026-12-31.jsonl`): of 194 readable
extensions (6 over 150 MB skipped), **46 (24%) contain npm package versions
with OSV advisories** - 14 ship 65 such copies in `node_modules`, 33 inline
110 into their bundles (e.g. dompurify in Quarto, GitLab Workflow, Google's
Data Cloud, Markdown Preview Enhanced, Mermaid, SQLite Viewer; @babel/core in
Tailwind CSS IntelliSense, Prisma, GraphQL, Cline; minimatch/brace-expansion
in Go, PowerShell, basedpyright, Kotlin and VS Code's built-in npm and JSON
extensions as published on Open VSX); 2 more have only candidate sets that
are all affected; the version check refuted 1 finding. 67 extensions inline
npm packages (3,548, 2,229 with exact versions). Part of the difference from
the 40 of 2026-12-30 is advisories published in between. With `--deep`
(`openvsx-top200-deep-2026-12-31.jsonl`): 56 (29%) - 49 more findings in 13
extensions, 10 of which had none (e.g. semver 7.3.5 in Auto Rename Tag
0.1.10, follow-redirects 1.15.3 in Tabnine, undici 7.28.0 in tldraw); these
versions are the best match among the releases compared, not proven exact
(three of them checked against lockfiles: exact,
`docs/measurements/handcheck-2026-12-31.md`).

Earlier measurements (scripts that read the files directly):

Shipped packages in the 200 most-downloaded Open VSX extensions (2026-12-30,
`docs/measurements/openvsx-top200-shipped-2026-12-30.jsonl`): 39 ship npm
packages, 14 of them versions with OSV advisories (62 copies), e.g. Live
Server 5.7.10 (19: follow-redirects 1.14.9, js-yaml 3.14.1, braces 3.0.2,
ajv 4.11.8, ...). Inlined into the extensions' own bundles
(`openvsx-top200-inlined-2026-12-30.jsonl`, versions stated in the files
only): 71 inline npm packages, 27 versions with advisories; together, 40 of
the 194 readable extensions (21%) contain vulnerable npm package versions.

Versions of inlined packages from the extension repositories' lockfiles
(2026-12-31, `scripts/measure-lockfile.mjs`, the 40 of those 200 extensions
whose bundles name packages without versions; 2,247 inlined packages):
1,238 had an exact version with release tags `v<version>`/`<version>` at the
repository root on GitHub; with tags found by name, the extension's folder in
its repository, and gitlab.com, 1,433 (`lockfile-2026-12-31-*.jsonl`), 168
with several candidate versions, and 646 without a version (no tag for the
release, or no lockfile in the repository); findings went from 53 to 58.
Of the 20 findings whose version came from a lockfile, the version check
confirmed 9, found another release closer for 2 (node-forge 1.4.0 instead of
1.4.4, affected too; GitLab's cross-spawn above, refuted), and could not tell
for 9 (mostly packages of which a bundle holds only a part); it added one
(GitLab Workflow: the lockfile pins protobufjs 7.6.6, the bundled code is
7.5.5's, which has advisories).

Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
