# Design notes

How an audit runs, and why the pieces are the way they are. (README.md describes behaviour for users.)

## Pipeline

1. **Extensions.** `discover.ts`: editor folders under the home directory (VS Code and forks, their remote servers),
   `VSCODE_EXTENSIONS` / `VSCODE_PORTABLE`, `extensions.json`, `.obsolete`. `.vsix` files: `vsix.ts` reads the zip
   without unpacking (wanted entries only; 64 MB per entry, 256 MB in all; target platform and pre-release from
   `extension.vsixmanifest`). `recommended.ts`: `.vscode/extensions.json` (JSON with comments) -> newest stable
   version from Open VSX.
2. **Shipped packages.** `shipped.ts`: every `node_modules` (nested, scoped), no symbolic links.
3. **Inlined packages.** `inlined.ts`: the extension's own code files (`ownFiles`, or the `.vsix` entries) go to
   @rootweave/inlined-dependency-audit's `detectInlined` (bundler comments, sourcemaps, versioned paths, banners).
   Packages named without a version: the extension repository's lockfile at the release - tags from git's ref
   advertisement (`versionTags`: exact tags first, then tags with the version as a part and a generic or own prefix,
   no pre-releases), the extension's folder when the root `package.json` is not the extension's (`extensionFolder`),
   GitHub or gitlab.com (`repositoryLocation` in inlined-dependency-audit). Several versions in the lockfile: module
   comparison (`chooseVersion`), else a candidate set.
4. **Advisories.** `osv.ts`: OSV querybatch for every (name, version) - only npm names and semver versions.
5. **Version check** (`deep.ts` `checkVersion`, on by default): lockfile versions compared with the bundle's code by
   fingerprints of nearby releases (5 each side, extended while the best match is at the edge). Reason: a lockfile
   describes the extension's own build; prebuilt bundles copied from dependencies (language servers) were built with
   another lockfile (GitLab Workflow: cross-spawn 7.0.6 in the lockfile, 7.1.2 in the code). A closer release with
   advisories replaces the finding's version; one with none refutes it (listed, not counted); ties do not confirm.
   Only packages whose name has any OSV advisory are checked (one batched query per run).
6. **--deep** (`searchCandidates` / `searchVersion`): packages named without any version, if their name has advisories:
   releases around each advisory range (before it, its start, last affected, first unaffected) and the newest of each
   major line, at most 24; a finding only when every release about as close has the advisory.
7. **Remedies.** `remedy.ts`: newest stable Open VSX version for the platform; each counted finding looked up in its
   `node_modules` and bundles: fixed / no longer there / still affected / other advisories / cannot tell (files not
   read, nothing named). The Marketplace is not used (its terms).
8. **Output.** Text (control characters replaced), JSON (`AuditResult`), CycloneDX 1.6.

## Counting rules (one place: `refuted` in audit.ts)

A finding counts unless the version check refuted it; candidate sets count when every candidate is affected
(`possible`). Exit status, the text summary, remedies and CycloneDX vulnerabilities use the same rule.

## Incomplete results

Any failed network request that could change the result (OSV, lockfile, tags, Open VSX for `recommended`) goes to
`errors` -> `incomplete` -> exit 2. Files that cannot be read inside an extension are warnings. Requests have time
limits (60 s; `.vsix` downloads 300 s).

## Measurements

`scripts/measure-top.mjs` (Open VSX top 200 of 2026-12-30, `--deep` optional), `scripts/measure-lockfile.mjs`
(lockfile coverage), `scripts/handcheck.mjs` (hand-check sample). Results in `docs/measurements/`.
