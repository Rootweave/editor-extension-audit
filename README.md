# editor-extension-audit

**Not released yet.** Work in progress; nothing is published on npm.

Editor extensions (VS Code, Cursor, Windsurf, VSCodium, code-server) run with
your user's rights, and most are JavaScript that bundles npm packages: some
ship them in `node_modules/`, many inline them into a minified `dist/`. No
scanner in your projects sees those packages, and the editors do not report
known vulnerabilities in them.

It audits the extensions installed on a machine (or `.vsix` files): the npm
packages each one ships in `node_modules/`, their OSV advisories, and whether
the newest version on Open VSX still has them; and the packages inlined into
extensions' own bundles (bundler comments, sourcemaps, license banners, and
the extension repository's lockfile at the released version), using
[inlined-dependency-audit](https://github.com/Rootweave/inlined-dependency-audit)'s
detection when that package is installed next to this one (it is not on npm
yet; until then inlined packages are not looked for, and the output says so).
Inlined packages are the larger part, by the measurements below. Their
limits: a package inlined without its name in the files is not seen; a
package named without a version is checked only when the extension's GitHub
repository has a lockfile at the release's tag (GitLab and other hosts are
not read), and a package with several versions in that lockfile is reported
only when every one of them is affected. A version from the lockfile is the
one the extension's own build used; for a bundle the extension copies in
prebuilt from a dependency (a language server, for example), the dependency's
build may have used another version. So such findings are checked against
the bundle's code (code fingerprints, from inlined-dependency-audit): the
lockfile's version and up to 5 releases on each side of it in its major line
are downloaded from npm and compared. The finding then says whether the code
confirms the version, matches another release better (with that release's
advisories), or cannot tell. A finding whose code matches a release without
any advisories better is still listed, but does not count for the exit
status, the remedy or the CycloneDX vulnerabilities. Packages whose lockfile
version has no advisories are checked too when a nearby release has some: if
their code matches that release better, a finding is added for it.
`--no-version-check` skips this (it downloads a few tarballs per such
finding). Example: GitLab Workflow 7.11.1's language server bundle; the
extension's lockfile pins cross-spawn 7.0.6 (affected), but the bundled code
matches 7.1.2 (44 of 59 fingerprints, 7.0.6: 27 of 49), which is fixed.
Files larger than 32 MB (some sourcemaps) are not read.

Measured on 2026-12-30 (the 60 most-downloaded extensions on Open VSX,
`docs/measurements/openvsx-top60-2026-12-30.jsonl`, an earlier script):
19 name inlined npm packages in their bundles (9 with exact versions), 6
ship packages, and 6 contain versions with OSV advisories - Cline (@babel/core 7.29.0), Quarto, GitLab Workflow and
Google's Data Cloud extension (dompurify), basedpyright (minimatch, semver,
brace-expansion, smol-toml), Live Server (send, braces, got, morgan in
`node_modules/`).

## On `main` so far

```
npm ci && npm run build
node dist/cli.js [--home DIR] [--json]      # installed extensions: shipped and inlined npm packages with OSV advisories
node dist/cli.js list                       # installed extensions of VS Code, Cursor, Windsurf, VSCodium, servers
node dist/cli.js vsix FILE.vsix... [--json] # the same for .vsix files (read without unpacking)
node dist/cli.js --extensions-dir DIR       # one extensions folder only (an editor's --extensions-dir)
node dist/cli.js [vsix FILE...] --cyclonedx # CycloneDX 1.6 SBOM: extensions with their npm packages nested
node dist/cli.js --no-remedy                # without the Open VSX lookup of newer versions
node dist/cli.js --no-version-check         # without the fingerprint check of versions from lockfiles
```

Installed extensions are found in the folders of VS Code, Insiders, Cursor,
Windsurf, VSCodium, Positron, OpenVSCode Server and their remote servers (also Codespaces), and in the
folder that `VSCODE_EXTENSIONS` (else `VSCODE_PORTABLE`, for portable
installs) names, as VS Code reads them (not with `--home`); using
`extensions.json` where the editor keeps it and skipping folders marked
obsolete; shipped packages are read from every `node_modules` in an
extension (also `server/` and `client/`), without following symbolic links.
For each extension with findings, the newest stable version on Open VSX for
the installed build's platform is checked (a pre-release only if the
installed one is): each finding is fixed there (a copy without advisories),
no longer shipped, still affected (a copy with one of the same advisories),
or shipped with other advisories. Inlined findings are looked up the same
way in the newer version's files (when its files name other inlined packages
but not this one, it counts as no longer inlined; when they name nothing, or
the package without a version, the answer is "cannot tell"). Extensions only on Microsoft's Marketplace get no remedy
(its terms limit the use of its offerings to Microsoft's products).
Extensions installed in WSL or on an SSH host live on that machine (in
`~/.vscode-server/extensions` and the like): run the tool there, or point
`--extensions-dir` at the folder (from Windows, for example
`\\wsl.localhost\Ubuntu\home\USER\.vscode-server\extensions`).
The CycloneDX output was checked with osv-scanner 2 (`scan source -L`): it
reports the same 19 packages for Live Server 5.7.10.

Example (Live Server 5.7.10 from Open VSX, 2026-12-30): 292 shipped npm
packages, 19 with OSV advisories (follow-redirects 1.14.9, js-yaml 3.14.1,
braces 3.0.2, ajv 4.11.8, ...).

Shipped packages in the 200 most-downloaded Open VSX extensions (2026-12-30,
`docs/measurements/openvsx-top200-shipped-2026-12-30.jsonl`): 39 ship npm
packages, 14 of them versions with OSV advisories (62 copies). Inlined into the
extensions' own bundles (`openvsx-top200-inlined-2026-12-30.jsonl`, exact
sources only): 71 inline npm packages, 27 versions with advisories; together,
40 of the 194 readable extensions (21%) contain vulnerable npm package
versions.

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
