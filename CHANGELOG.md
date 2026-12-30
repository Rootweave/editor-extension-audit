# Changelog

## Unreleased

- Installed extensions of VS Code, Insiders, Cursor, Windsurf, VSCodium, Positron, OpenVSCode Server and their remote servers (also Codespaces),
  using `extensions.json` and `.obsolete`; the folder `VSCODE_EXTENSIONS` or `VSCODE_PORTABLE` names; `--extensions-dir`.
- The npm packages each extension ships (every node_modules, nested and scoped; no symbolic links followed) with OSV
  advisories; `.vsix` files without unpacking (limits against zip bombs).
- Remedies: the newest stable Open VSX version for the installed platform, and which findings it fixes, no longer
  ships, or still has.
- CycloneDX 1.6 output (extensions with their packages nested).
