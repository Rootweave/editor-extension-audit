# Hand check of inlined findings (2026-12-31)

16 inlined findings, evenly spread over the 110 of the top-200 run (`openvsx-top200-tool-2026-12-31.jsonl`, sample
by `scripts/handcheck.mjs`), checked against the extension files:

- Present: all 16 (the package's code or name is in the file named; for sourcemaps, in the map's sources).
- Version stated in the files (license banner, versioned path, pnpm path in a sourcemap): 9 - each version found in
  the file (e.g. `DOMPurify 3.1.7` banner in Malloy, `unzipper@0.10.14/node_modules/unzipper/...` in Roo Code's map,
  `minimatch@10.2.5` in basedpyright's map).
- Chosen among lockfile candidates by module comparison: 2 (semver 7.7.3 in Continue, minimatch 5.1.6 in PowerShell).
- Version from the repository lockfile: 5 - version check confirmed 1 (minimatch 3.0.4 in Kotlin), found a closer
  release for 1 (Continue: lockfile @ai-sdk/provider-utils 4.0.15, code closer to 4.0.21, which has advisories too;
  the finding says so), could not tell for 3 (GitLab's lodash-es, GraphQL's minimatch 3.0.4, Qwen's hono; small parts
  bundled) - reported with "version from the repository lockfile, not confirmed by its code".

No finding was wrong about the package being there; versions are exact where the files state them, and marked where
they come from a lockfile.
