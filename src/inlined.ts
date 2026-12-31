// The npm packages inlined into an extension's own files (bundled, not in node_modules), with versions: from
// @rootweave/inlined-dependency-audit's detection (bundler comments, sourcemaps, versioned paths, banners), then the
// extension repository's lockfile at its version tag for packages named without a version. The detection package is
// loaded when available (injected in tests); without it, inlined packages are not reported and a note says so.
import type { Extension } from './discover.js'
import type { Fetcher } from './osv.js'
import { compareVersions } from './remedy.js'

export interface InlinedFound {
  name: string
  version: string | null
  /** Several versions in the repository lockfile: one of them is inlined (version null). */
  candidates?: string[]
  /** How it was recognized (bundler-comment, sourcemap, ..., upstream-lockfile). */
  how: string[]
  /** The extension's files that hold it (relative). */
  files: string[]
}

/** The parts of @rootweave/inlined-dependency-audit used here. */
export interface Detection {
  packageFiles: (root: string) => Map<string, string>
  reachableFiles: (manifest: object, files: Map<string, string>) => Set<string>
  detectInlined: (manifest: object, files: Map<string, string>, reachable?: Set<string>) => Array<{ name: string, version: string | null, evidence: Array<{ kind: string, file: string }> }>
  lockAtRefs: (label: string, repository: unknown, refs: Array<[string, 'gitHead' | 'tag']>, fetcher: Fetcher, notes: string[], errors?: string[]) => Promise<{ versions: Map<string, Set<string>>, ref: string, file: string } | null>
}

export type DetectionLoader = () => Promise<Detection | null>

export const loadDetection: DetectionLoader = async () => {
  try { return (await import('@rootweave/inlined-dependency-audit' as string)) as Detection } catch { return null }
}

/**
 * The packages inlined into an extension's files (`files`: relative path -> text; default: read from `ext.path`),
 * versions from the files, else the extension repository's lockfile at its version tag.
 */
export async function inlinedPackages (ext: Extension, manifest: { repository?: unknown, version?: unknown }, detection: Detection, fetcher: Fetcher, notes: string[], errors: string[], given?: Map<string, string>): Promise<InlinedFound[]> {
  const files = given ?? detection.packageFiles(ext.path)
  const found = detection.detectInlined({ ...manifest, name: `${ext.publisher}.${ext.name}` }, files, detection.reachableFiles(manifest, files))
  const out: InlinedFound[] = found.map((i) => ({ name: i.name, version: i.version, how: [...new Set(i.evidence.map((e) => e.kind))], files: [...new Set(i.evidence.map((e) => e.file))].sort() }))
  if (out.some((i) => i.version === null)) {
    const lock = await detection.lockAtRefs(`${ext.id}@${ext.version}`, manifest.repository, [[`v${ext.version}`, 'tag'], [ext.version, 'tag']], fetcher, notes, errors)
    for (const i of out.filter((x) => x.version === null)) {
      const vs = [...(lock?.versions.get(i.name) ?? [])].sort(compareVersions)
      if (vs.length === 1) { i.version = vs[0] as string; i.how.push('upstream-lockfile') } else if (vs.length > 1) { i.candidates = vs; i.how.push('upstream-lockfile') }
    }
  }
  return out
}
