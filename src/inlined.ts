// The npm packages inlined into an extension's own files (bundled, not in node_modules), with versions: from
// @rootweave/inlined-dependency-audit's detection (bundler comments, sourcemaps, versioned paths, banners), then the
// extension repository's lockfile at its version tag for packages named without a version. The detection package is
// loaded when available (injected in tests); without it, inlined packages are not reported and a note says so.
import type { Extension } from './discover.js'
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Fetcher } from './osv.js'
import { compareVersions } from './remedy.js'
import type { Fingerprinting } from './deep.js'

export interface InlinedFound {
  name: string
  version: string | null
  /** Several versions in the repository lockfile: one of them is inlined (version null). */
  candidates?: string[]
  /** How it was recognized (bundler-comment, sourcemap, ..., upstream-lockfile). */
  how: string[]
  /** The extension's files that hold it (relative). */
  files: string[]
  /** When the version check found the code closer to another release: the version the lockfile pins (`version` is
   * the closer release). */
  lockfileVersion?: string
}

/** The parts of @rootweave/inlined-dependency-audit used here. */
export interface Detection extends Partial<Fingerprinting> {
  /** Not used (the extension's files are read here, with the same limits as .vsix files). */
  packageFiles?: (root: string) => Map<string, string>
  reachableFiles: (manifest: object, files: Map<string, string>) => Set<string>
  detectInlined: (manifest: object, files: Map<string, string>, reachable?: Set<string>) => Array<{ name: string, version: string | null, evidence: Array<{ kind: string, file: string }>, modules?: Array<{ file: string, path: string, start: number, end: number }> }>
  /** Chooses among candidate versions by comparing the bundle's modules with each version's files (optional). */
  chooseVersion?: (name: string, candidates: string[], modules: Array<{ path: string, code: string }>, fetcher: Fetcher, bytes: (url: string) => Promise<Uint8Array | null>, notes: string[]) => Promise<{ version: string | null, remaining: string[] }>
  /** Where a repository field points (GitHub or gitlab.com): its name and raw file URLs. Optional: without it only
   * v<version> and <version> are tried, at the root. */
  repositoryLocation?: (repository: unknown) => { repository: string, raw: (ref: string, file: string) => string } | null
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
export async function inlinedPackages (ext: Extension, manifest: { repository?: unknown, version?: unknown }, detection: Detection, fetcher: Fetcher, notes: string[], errors: string[], given?: Map<string, string>, warnings?: string[]): Promise<InlinedFound[]> {
  const files = given ?? ownFiles(ext.path, warnings ?? notes)
  const found = detection.detectInlined({ ...manifest, name: `${ext.publisher}.${ext.name}` }, files, detection.reachableFiles(manifest, files))
  const out: InlinedFound[] = found.map((i) => ({ name: i.name, version: i.version, how: [...new Set(i.evidence.map((e) => e.kind))], files: [...new Set(i.evidence.map((e) => e.file))].sort() }))
  // The modules the bundler comments delimit, per package (for choosing among candidate versions).
  const modulesOf = new Map(out.map((o, k) => [o, found[k]?.modules ?? []]))
  if (out.some((i) => i.version === null)) {
    const location = detection.repositoryLocation?.(manifest.repository) ?? null
    // https://github.com/owner/name or https://gitlab.com/group/name
    const web = location === null ? null : location.repository.startsWith('gitlab.com/') ? `https://${location.repository}` : `https://github.com/${location.repository}`
    const tags = web !== null ? await versionTags(web, ext.version, fetcher, ext.name, errors) : null
    const refs: Array<[string, 'tag']> = (tags !== null && tags.length > 0 ? tags : [`v${ext.version}`, ext.version]).map((t) => [t, 'tag'])
    const label = `${ext.id}@${ext.version}`
    // Where the extension lives in its repository: the root if its package.json there is the extension's, else a folder
    // whose package.json is (extension/, client/, packages/NAME, ...), else the root (a root lockfile can belong to other
    // tooling or the server half of a language server repository).
    let repositoryField = manifest.repository
    if (location !== null && web !== null && tags !== null && tags.length > 0 && !hasDirectory(manifest.repository)) {
      const tag = tags[0] as string
      if (await isExtensionAt(location.raw, tag, '', ext, fetcher) !== true) {
        const dir = await extensionFolder(location.raw, tag, ext, fetcher)
        if (dir !== null) repositoryField = { type: 'git', url: web, directory: dir }
      }
    }
    // A failed request is an error (the result is incomplete); versions stated in the files are kept.
    let lock: Awaited<ReturnType<Detection['lockAtRefs']>> = null
    try { lock = await detection.lockAtRefs(label, repositoryField, refs, fetcher, notes, errors) } catch (e) { errors.push(`${label}: repository lockfile not read (${e instanceof Error ? e.message : String(e)})`) }
    for (const i of out.filter((x) => x.version === null)) {
      const vs = [...(lock?.versions.get(i.name) ?? [])].sort(compareVersions)
      if (vs.length === 1) { i.version = vs[0] as string; i.how.push('upstream-lockfile') } else if (vs.length > 1) {
        i.how.push('upstream-lockfile')
        // Several: the bundle's modules (bundler comments) compared with each candidate's files, as
        // inlined-dependency-audit does.
        const mods = (modulesOf.get(i) ?? []).map((m) => ({ path: m.path, code: (files.get(m.file) ?? '').slice(m.start, m.end) }))
        const choice = mods.length > 0 && detection.chooseVersion !== undefined && detection.cachedBytes !== undefined
          ? await detection.chooseVersion(i.name, vs, mods, fetcher, detection.cachedBytes(null), notes).catch(() => null)
          : null
        if (choice !== null && choice.version !== null) { i.version = choice.version; i.how.push('module-comparison') } else i.candidates = choice !== null && choice.remaining.length > 0 ? choice.remaining : vs
      }
    }
  }
  return out
}

const MAX_REFS = 20 * 1024 * 1024
/** Words a release tag may put before the version (release-v1.2.3, extensions-1.2.3, vscode/v1.2.3). */
const GENERIC = new Set(['release', 'releases', 'rel', 'version', 'ver', 'tag', 'vscode', 'extension', 'extensions', 'vsix', 'stable', 'v'])
const escape = (t: string): string => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/**
 * The tags of a repository (`web`: https://github.com/owner/name or https://gitlab.com/group/name) that name `version` (from git's smart HTTP ref advertisement: one request, no API
 * rate limit): v<version> and <version> first, then tags with the version as a separate part (v1.142.0-vsix,
 * vscode-v1.2.3, name@1.2.3), those containing `name` first, then shortest first, at most 4. Null if the tags cannot be read.
 */
export async function versionTags (web: string, version: string, fetcher: Fetcher, name = '', errors?: string[]): Promise<string[] | null> {
  if (!/^https:\/\/(?:github\.com\/[\w.-]+\/[\w.-]+|gitlab\.com(?:\/[\w.-]+){2,6})$/.test(web) || web.split('/').slice(3).some((x) => x === '.' || x === '..') || !/^[\w.+-]{1,100}$/.test(version)) return null
  let text: string
  try {
    const res = await fetcher(`${web}.git/info/refs?service=git-upload-pack`)
    // 404/401: no such public repository (the plain tags are tried); other failures make the result incomplete.
    if (res.status !== 200) { if (res.status !== 404 && res.status !== 401) errors?.push(`${web}: tags not read (HTTP ${res.status})`); return null }
    text = await res.text()
  } catch (e) { errors?.push(`${web}: tags not read (${e instanceof Error ? e.message : String(e)})`); return null }
  if (text.length > MAX_REFS) return null
  const tags = new Set<string>()
  for (const m of text.matchAll(/[0-9a-f]{40} refs\/tags\/([^\s\0^]{1,200})/g)) tags.add(m[1] as string)
  const exact = [`v${version}`, version].filter((t) => tags.has(t))
  const part = new RegExp(`^(.*?)v?${escape(version)}($|[^0-9A-Za-z.].*$)`)
  const norm = (t: string): string => t.toLowerCase().replace(/[^a-z0-9]/g, '')
  // What may come before the version: nothing, a generic word, or the extension's name (another package's tag in a
  // monorepo, core@1.0.0, would give another package's lockfile state); after it: not a pre-release (-rc.1, -beta).
  const ownPrefix = (prefix: string): boolean => {
    const p = norm(prefix)
    return p === '' || GENERIC.has(p) || (name !== '' && (norm(name).includes(p) || p.includes(norm(name))))
  }
  const preRelease = (suffix: string): boolean => /^-(?:\d|(?:rc|alpha|beta|pre|preview|next|canary|dev|nightly|insiders?|snapshot)(?![a-z]))/i.test(suffix)
  const named = (t: string): number => (name !== '' && norm(t).includes(norm(name)) ? 0 : 1)
  const others = [...tags].filter((t) => {
    if (exact.includes(t)) return false
    const m = part.exec(t)
    return m !== null && ownPrefix(m[1] as string) && !preRelease(m[2] as string)
  }).sort((a, b) => named(a) - named(b) || a.length - b.length || (a < b ? -1 : 1))
  return [...exact, ...others].slice(0, 4)
}

const hasDirectory = (repository: unknown): boolean => typeof repository === 'object' && repository !== null && typeof (repository as { directory?: unknown }).directory === 'string'

/** Folders where repositories keep a VS Code extension next to other code. */
const FOLDERS = (name: string): string[] => ['extension', 'client', 'vscode', 'editors/vscode', 'packages/vscode', `packages/${name}`, `extensions/${name}`, 'apps/vscode', `apps/${name}`]

/** Whether `dir` ('' = root) of the repository at `tag` holds this extension's package.json (null: none readable). */
export async function isExtensionAt (raw: (ref: string, file: string) => string, tag: string, dir: string, ext: { publisher: string, name: string }, fetcher: Fetcher): Promise<boolean | null> {
  if (!/^[\w.@/+-]{1,200}$/.test(tag) || tag.split('/').some((x) => x === '' || x === '.' || x === '..')) return null
  if (dir !== '' && (!/^[\w./-]+$/.test(dir) || dir.split('/').some((x) => x === '' || x === '.' || x === '..'))) return null
  try {
    const res = await fetcher(raw(tag, dir === '' ? 'package.json' : `${dir}/package.json`))
    if (res.status !== 200) return null
    const m = JSON.parse(await res.text()) as { name?: unknown, publisher?: unknown }
    return typeof m.name === 'string' && typeof m.publisher === 'string' && m.name.toLowerCase() === ext.name.toLowerCase() && m.publisher.toLowerCase() === ext.publisher.toLowerCase()
  } catch { return null }
}

/** The folder of the repository (`raw`: its file URLs) at `tag` whose package.json is this extension's, or null. */
export async function extensionFolder (raw: (ref: string, file: string) => string, tag: string, ext: { publisher: string, name: string }, fetcher: Fetcher): Promise<string | null> {
  for (const dir of [...new Set(FOLDERS(ext.name))]) if (await isExtensionAt(raw, tag, dir, ext, fetcher) === true) return dir
  return null
}

// The files inlined-package detection reads, as for .vsix files: code and package.json files outside node_modules and
// .git, no symbolic links, each at most 64 MB (main bundles reach 50 MB), all at most 256 MB.
const CODE = /\.(c|m)?js(\.map)?$|(^|\/)package\.json$/
const MAX_FILE = 64 * 1024 * 1024
const MAX_TOTAL = 256 * 1024 * 1024

/** An installed extension's own code files (relative path -> text). */
export function ownFiles (root: string, warnings: string[] = []): Map<string, string> {
  const out = new Map<string, string>()
  let total = 0
  let full = false
  const walk = (dir: string, rel: string, depth: number): void => {
    if (depth > 30 || full) return
    let entries: string[]
    try { entries = readdirSync(dir).sort() } catch { return }
    for (const e of entries) {
      if (e === 'node_modules' || e === '.git') continue
      const p = join(dir, e)
      const r = rel === '' ? e : `${rel}/${e}`
      let st
      try { st = lstatSync(p) } catch { continue }
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) { walk(p, r, depth + 1); continue }
      if (!st.isFile() || !CODE.test(r)) continue
      if (st.size > MAX_FILE) { warnings.push(`${p}: larger than 64 MB, not read`); continue }
      if (total + st.size > MAX_TOTAL) { warnings.push(`${root}: more than 256 MB of code, the rest not read`); full = true; return }
      try { out.set(r, readFileSync(p, 'utf8')); total += st.size } catch {}
    }
  }
  walk(root, '', 0)
  return out
}
