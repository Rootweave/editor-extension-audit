# Changelog

## 0.1.1 (2027-01-02)

- inlined-dependency-audit ^0.1.2: more version banners and strings recognized (Bootstrap, jQuery UI, moment, axios, ...).

## 0.1.0 (2026-12-31)

First release.

- Installed extensions of VS Code, Insiders, Cursor, Windsurf, VSCodium, Positron, OpenVSCode Server and their remote servers (also Codespaces),
  using `extensions.json` and `.obsolete`; the folder `VSCODE_EXTENSIONS` or `VSCODE_PORTABLE` names; `--extensions-dir`.
- The npm packages each extension ships (every node_modules, nested and scoped; no symbolic links followed) with OSV
  advisories; `.vsix` files without unpacking (limits against zip bombs).
- Remedies: the newest stable Open VSX version for the installed platform, and which findings it fixes, no longer
  ships, still has, or ships with other advisories (unknown, not "none", when Open VSX lists too many newer versions).
- Untrusted extension files: only npm names and semver versions are looked up, control characters are not printed,
  malformed manifests are skipped with a warning.
- Packages inlined into extensions' own files, through @rootweave/inlined-dependency-audit when installed (exact versions
  from the files or the extension repository's lockfile at the version tag; candidate sets reported only when all are
  affected); in the text, JSON and CycloneDX output, for installed extensions and .vsix files (`auditVsix`); remedies
  look inlined findings up in the newer version's files ("cannot tell" when they name nothing).
- The extension repository's lockfile: release tags found by name (v1.2.3-vsix, release-v1.2.3, amazonq/v1.2.3, ...)
  through git's ref advertisement, the extension's folder in its repository (extension/, client/, packages/NAME, ...),
  GitHub and gitlab.com; inlined findings say when their version comes from that lockfile.
- Version check: inlined findings whose version comes from the lockfile are compared with the bundle's code (fingerprints
  of nearby releases from npm); a finding whose code matches an unaffected release better does not count for the exit
  status (JSON: `refuted: true`). `--no-version-check`.
- `--deep`: inlined packages named without any version (and with OSV advisories at all) looked for by fingerprints
  among the releases around their advisories' ranges; a finding only when every close release has the advisory.
  The closest candidate is refined among the releases of its major line; releases published after the extension
  version (Open VSX) are not compared (also in the version check).
- CycloneDX 1.6 output (extensions with their packages nested; inlined packages and candidate sets too), also for
  `.vsix` files.
- `recommended [DIR]`: the extensions a project recommends (`.vscode/extensions.json`, `*.code-workspace`), newest
  stable version from Open VSX, audited like `.vsix` files.
- Candidate versions narrowed by module comparison (bundler comments), as inlined-dependency-audit does.
- Limits: files up to 64 MB, at most 256 MB of code per extension; `.vsix` target platform and pre-release from
  `extension.vsixmanifest`.
- Exit status 2 when an advisory, lockfile or tag lookup fails or a `.vsix` cannot be read; `--help`, `--version`;
  unknown options are usage errors.
