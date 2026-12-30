# editor-extension-audit

**Not released yet.** Work in progress; nothing is published on npm.

Editor extensions (VS Code, Cursor, Windsurf, VSCodium, code-server) run with
your user's rights, and most are JavaScript that bundles npm packages: some
ship them in `node_modules/`, many inline them into a minified `dist/`. No
scanner in your projects sees those packages, and the editors do not report
known vulnerabilities in them.

Planned: audit the extensions installed on a machine (or in a CI image, or a
`.vsix` file): the npm packages each one ships or inlines, with versions
(package.json files, bundler comments, sourcemaps, and the extension
repository's lockfile at the released version, using
[inlined-dependency-audit](https://github.com/Rootweave/inlined-dependency-audit)'s
detection), their OSV advisories, and whether the newest version of the
extension still ships an affected copy.

Measured on 2026-12-30 (the 60 most-downloaded extensions on Open VSX,
`docs/measurements/openvsx-top60-2026-12-30.jsonl`, exact versions from the
files only): 19 inline npm packages, 6 ship packages, and 6 contain versions
with OSV advisories - Cline (@babel/core 7.29.0), Quarto, GitLab Workflow and
Google's Data Cloud extension (dompurify), basedpyright (minimatch, semver,
brace-expansion, smol-toml), Live Server (send, braces, got, morgan in
`node_modules/`).

Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
