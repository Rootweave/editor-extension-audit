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

## --deep versions against lockfiles at release dates

Three `--deep` findings whose extensions keep a lockfile in their repository without a release tag: the lockfile at
the last commit before the Open VSX release date (GitHub commits API, `until=`) as ground truth.

| Extension | Package | Lockfile at release | --deep, first version | --deep, refined + release dates |
|---|---|---|---|---|
| formulahendry.auto-rename-tag 0.1.10 (2022-03-03) | semver | 7.3.5 | 7.5.1 (published 2023) | 7.3.5 |
| yzhang.markdown-all-in-one 3.6.2 (2024-01-16) | linkify-it | 4.0.1 | 4.0.1 | 4.0.1 |
| TabNine.tabnine-vscode 3.346.8 (2026-06-01) | follow-redirects | 1.15.3, 1.15.2 | 1.15.3 | 1.15.3 |

The first version of `--deep` took the closest of a few candidate releases; the refinement among the releases of its
major line, and leaving out releases published after the extension, make all three exact. (All three findings were
right about being affected in every version; only the version text was off.)
