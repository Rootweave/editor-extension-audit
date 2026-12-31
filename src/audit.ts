// Per extension: the npm packages it ships (node_modules) and those inlined into its own files (bundled; from
// @rootweave/inlined-dependency-audit's detection when that package is installed), with their OSV advisories.
import { lstatSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, sep } from 'node:path'
import type { Extension } from './discover.js'
import { inlinedPackages, loadDetection, type Detection, type InlinedFound } from './inlined.js'
import { osvAdvisories, timedFetch, type Fetcher } from './osv.js'
import { compareVersions, openVsxRemedy, type BytesFetcher, type Remedy } from './remedy.js'
import { readVsix, type VsixContents } from './vsix.js'
import { advisoryRanges, allReleases, checkVersion, extensionPublished, nearby, publishedBy, releaseTimes, searchCandidates, searchVersion, type Fingerprinting, type VersionCheck, type VersionSearch } from './deep.js'
import { shippedPackages, type ShippedPackage } from './shipped.js'

/** A copy of an npm package with advisories: in node_modules (path: its folder) or inlined (path: the file holding it). */
export interface ExtensionFinding {
  package: string
  version: string
  how: 'shipped' | 'inlined'
  path: string
  advisories: string[]
  /** Inlined: how the package and its version were recognized ("upstream-lockfile": the version is the one the
   * extension repository's lockfile pins). */
  recognizedBy?: string[]
  /** For a version from the lockfile: whether the bundle's code matches it (see deep.ts). */
  versionCheck?: VersionCheck
  /** The version check found the code closer to a release without advisories: listed, but not counted (exit status,
   * remedies, CycloneDX). */
  refuted?: true
  /** With `deep`: the version was found by the code among the package's releases (see deep.ts). */
  versionSearch?: VersionSearch
}
/**
 * An inlined package whose version is one of several (the extension repository's lockfile pins more than one), every
 * one of them with advisories: `advisories` are those all candidates share, or else all of them.
 */
export interface PossibleFinding { package: string, candidates: string[], how: 'inlined', path: string, advisories: string[] }
export interface ExtensionResult {
  extension: Extension
  /** How many npm packages it ships in node_modules. */
  shipped: number
  /** The packages inlined into its own files (when looked for), with or without advisories. */
  inlined?: InlinedFound[]
  findings: ExtensionFinding[]
  possible?: PossibleFinding[]
  remedy?: Remedy | null
}
export interface AuditResult {
  extensions: ExtensionResult[]
  warnings: string[]
  notes: string[]
  incomplete: boolean
  /** Whether inlined packages were looked for (@rootweave/inlined-dependency-audit installed). */
  inlinedDetection: boolean
}

const MAX_MANIFEST = 4 * 1024 * 1024
function manifestOf (path: string): { repository?: unknown, version?: string, main?: unknown, browser?: unknown } {
  try {
    const file = join(path, 'package.json')
    if (statSync(file).size > MAX_MANIFEST) return {}
    const t = readFileSync(file, 'utf8')
    const m = JSON.parse(t.charCodeAt(0) === 0xfeff ? t.slice(1) : t) as unknown
    return typeof m === 'object' && m !== null && !Array.isArray(m) ? m as Record<string, unknown> : {}
  } catch { return {} }
}

export interface AuditOptions {
  fetch?: Fetcher
  /** Look up the newest Open VSX version (default true). */
  remedy?: boolean
  bytes?: BytesFetcher
  /** Inlined-package detection (default: @rootweave/inlined-dependency-audit if installed; null: not looked for). */
  detection?: Detection | null
  /** Check inlined findings whose version comes from the repository lockfile by code fingerprints (default true;
   * downloads nearby releases of each such package from npm). */
  versionCheck?: boolean
  /** Look for the release of inlined packages named without any version (and with OSV advisories at all) by code
   * fingerprints among the releases around their advisories' ranges (downloads up to 24 tarballs per package). */
  deep?: boolean
}

interface Item {
  extension: Extension
  shipped: ShippedPackage[]
  inlined: InlinedFound[] | null
  /** An extension file's text by relative path (undefined: not readable). */
  read: (rel: string) => string | undefined
}

const MAX_FILE = 64 * 1024 * 1024
const fileReader = (root: string) => (rel: string): string | undefined => {
  if (rel === '' || rel.split('/').some((x) => x === '' || x === '.' || x === '..')) return undefined
  try {
    // Regular files inside the extension only (no symbolic links, FIFOs or devices: reading one could block or never end).
    const f = join(root, rel)
    const st = lstatSync(f)
    if (!st.isFile() || st.size > MAX_FILE) return undefined
    const real = realpathSync(f)
    const base = realpathSync(root)
    if (!real.startsWith(base + sep)) return undefined
    return readFileSync(f, 'utf8')
  } catch { return undefined }
}

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e))

/** The installed extensions (folders): shipped and inlined packages, advisories, remedies. */
export async function auditExtensions (extensions: Extension[], options: AuditOptions = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? timedFetch
  const detection = options.detection === undefined ? await loadDetection() : options.detection
  const warnings: string[] = []
  const errors: string[] = []
  const notes: string[] = []
  const items: Item[] = []
  for (const e of extensions) {
    const shipped = shippedPackages(e.path, warnings)
    let inlined: InlinedFound[] | null = null
    if (detection !== null) {
      try { inlined = await inlinedPackages(e, manifestOf(e.path), detection, fetcher, notes, errors, undefined, warnings) } catch (err) { errors.push(`${e.id}: inlined packages not read (${message(err)})`) }
    }
    items.push({ extension: e, shipped, inlined, read: fileReader(e.path) })
  }
  return await finish(items, detection, fetcher, options, warnings, errors, notes)
}

/** .vsix files (path and bytes): the same audit without unpacking them. Unreadable files are reported in `warnings`
 * (and make the result incomplete). */
export async function auditVsix (files: Array<{ path: string, bytes: Uint8Array }>, options: AuditOptions = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? timedFetch
  const detection = options.detection === undefined ? await loadDetection() : options.detection
  const warnings: string[] = []
  const errors: string[] = []
  const notes: string[] = []
  const items: Item[] = []
  for (const f of files) {
    const vw: string[] = []
    let v
    try { v = readVsix(f.bytes, vw, detection !== null) } catch (e) { errors.push(`${f.path}: ${message(e)}`); continue }
    warnings.push(...vw.map((w) => `${f.path}: ${w}`))
    const extension: Extension = { id: `${v.publisher}.${v.name}`.toLowerCase(), publisher: v.publisher, name: v.name, version: v.version, path: f.path, editor: 'vsix', ...(v.targetPlatform !== undefined ? { targetPlatform: v.targetPlatform } : {}), ...(v.preRelease === true ? { preRelease: true } : {}) }
    let inlined: InlinedFound[] | null = null
    if (detection !== null) {
      try { inlined = await inlinedPackages(extension, v.manifest, detection, fetcher, notes, errors, v.files) } catch (err) { errors.push(`${f.path}: inlined packages not read (${message(err)})`) }
    }
    const files = v.files
    items.push({ extension, shipped: v.shipped, inlined, read: (rel) => files.get(rel) })
  }
  return await finish(items, detection, fetcher, options, warnings, errors, notes)
}

async function finish (items: Item[], detection: Detection | null, fetcher: Fetcher, options: AuditOptions, warnings: string[], errors: string[], notes: string[]): Promise<AuditResult> {
  const pairs = items.flatMap((x) => [
    ...x.shipped.map((p) => ({ name: p.name, version: p.version })),
    ...(x.inlined ?? []).flatMap((i) => (i.version !== null ? [i.version] : i.candidates ?? []).map((version) => ({ name: i.name, version })))
  ])
  const adv = await osvAdvisories(pairs, fetcher, errors)
  const idsOf = (name: string, version: string): string[] => adv.get(`${name}@${version}`) ?? []
  const results: ExtensionResult[] = items.map(({ extension, shipped, inlined }) => {
    const findings: ExtensionFinding[] = shipped.flatMap((p) => {
      const ids = idsOf(p.name, p.version)
      return ids.length > 0 ? [{ package: p.name, version: p.version, how: 'shipped' as const, path: p.path, advisories: ids }] : []
    })
    const possible: PossibleFinding[] = []
    for (const i of inlined ?? []) {
      const path = i.files[0] ?? ''
      if (i.version !== null) {
        const ids = idsOf(i.name, i.version)
        if (ids.length > 0) findings.push({ package: i.name, version: i.version, how: 'inlined', path, advisories: ids, recognizedBy: [...i.how] })
      } else if (i.candidates !== undefined && i.candidates.length > 0) {
        // Only when every candidate is affected: otherwise the inlined copy may well be a safe one.
        const per = i.candidates.map((v) => idsOf(i.name, v))
        if (per.every((ids) => ids.length > 0)) {
          const shared = (per[0] ?? []).filter((id) => per.every((ids) => ids.includes(id)))
          possible.push({ package: i.name, candidates: i.candidates, how: 'inlined', path, advisories: shared.length > 0 ? shared : [...new Set(per.flat())].sort() })
        }
      }
    }
    return { extension, shipped: shipped.length, ...(inlined !== null ? { inlined } : {}), findings, ...(possible.length > 0 ? { possible } : {}) }
  })
  const runCache = new RunCache(fetcher)
  if (options.versionCheck !== false && detection !== null) await checkVersions(items, results, detection, fetcher, notes, errors, runCache)
  if (options.deep === true && detection !== null) await searchVersions(items, results, detection, fetcher, notes, errors, runCache)
  // Remedies: the newest version on Open VSX, and what happens there to each finding (inlined ones through the same
  // detection on the newer .vsix).
  if (options.remedy !== false) {
    for (const r of results) {
      // What counts: findings the version check does not refute, and candidate sets that are all affected.
      const counted = [
        ...r.findings.filter((f) => !refuted(f)).map((f) => ({ package: f.package, version: f.version, advisories: f.advisories, how: f.how })),
        ...(r.possible ?? []).map((f) => ({ package: f.package, version: f.candidates.join(' or '), advisories: f.advisories, how: 'inlined' as const }))
      ]
      if (counted.length === 0) continue
      const inlinedOf = detection === null
        ? undefined
        : async (c: VsixContents, version: string): Promise<InlinedFound[] | null> => {
          const local: string[] = []
          try {
            const found = await inlinedPackages({ ...r.extension, version, path: '' }, c.manifest, detection, fetcher, notes, local, c.files)
            notes.push(...local.map((e) => `${r.extension.id}@${version}: ${e}`))
            return found
          } catch (e) { notes.push(`${r.extension.id}@${version}: inlined packages not read (${message(e)})`); return null }
        }
      try { r.remedy = await openVsxRemedy(r.extension, counted, fetcher, notes, options.bytes, inlinedOf) } catch (e) { notes.push(`${r.extension.id}: ${message(e)}`); r.remedy = null }
    }
  }
  for (const r of results) for (const f of r.findings) if (refuted(f)) f.refuted = true
  return { extensions: results, warnings: [...warnings, ...errors], notes, incomplete: errors.length > 0, inlinedDetection: detection !== null }
}

const fingerprinting = (d: Detection): Fingerprinting | null =>
  d.fingerprints !== undefined && d.containment !== undefined && d.packagePrints !== undefined && d.cachedBytes !== undefined
    ? { fingerprints: d.fingerprints, containment: d.containment, packagePrints: d.packagePrints, cachedBytes: d.cachedBytes }
    : null

/**
 * Inlined packages whose version comes from the lockfile, checked by fingerprints: those with advisories (findings),
 * and those without when a nearby release has advisories (the bundle may hold that one: then a finding is added for
 * it, its version the closer release's).
 */
async function checkVersions (items: Item[], results: ExtensionResult[], detection: Detection, fetcher: Fetcher, notes: string[], errors: string[], runCache: RunCache): Promise<void> {
  const fp = fingerprinting(detection)
  if (fp === null) { notes.push('version check: the installed inlined-dependency-audit has no fingerprints'); return }
  const printsOf = fp.packagePrints(fetcher, fp.cachedBytes(null), notes)
  const fromLockfile = (i: InlinedFound): boolean => i.version !== null && i.how.includes('upstream-lockfile') && !i.how.includes('module-comparison')
  // First, which of those packages have any advisory at all (one batched query): the others cannot change a result.
  const affectedNames = await namesWithAdvisories([...new Set(items.flatMap((x) => (x.inlined ?? []).filter(fromLockfile).map((i) => i.name)))], fetcher, errors)
  for (let k = 0; k < results.length; k++) {
    const r = results[k] as ExtensionResult
    const item = items[k] as Item
    for (const i of item.inlined ?? []) {
      // Versions from the lockfile alone (one chosen by module comparison is already checked against the code).
      if (!fromLockfile(i) || affectedNames?.has(i.name) === false) continue
      const version = i.version as string
      const finding = r.findings.find((f) => f.how === 'inlined' && f.package === i.name && f.version === version)
      try {
        const all = await runCache.releases(i.name)
        const fullLine = all === null || !all.includes(version) ? null : all.filter((v) => major(v) === major(version))
        if (fullLine === null) { if (finding !== undefined) finding.versionCheck = { result: 'unknown', lockfileVersion: version, compared: 0 }; continue }
        const adv = await osvAdvisories(nearby(fullLine, version).map((v) => ({ name: i.name, version: v })), fetcher, errors)
        // A clean version whose neighbours are clean too: nothing the check could change. (Not known: errors says so.)
        if (finding === undefined && !nearby(fullLine, version).some((v) => (adv.get(`${i.name}@${v}`) ?? []).length > 0)) continue
        // Releases published after the extension cannot be in its bundle.
        const ok = await runCache.publishedFilter(i.name, r.extension)
        const line = fullLine.filter((v) => v === version || ok(v))
        // The code holding it: the files named as evidence (a sourcemap stands for the file it maps).
        const code = [...new Set(i.files.map((x) => x.replace(/\.map$/, '')))].map((x) => item.read(x)).filter((x): x is string => x !== undefined)
        const c = await checkVersion(i.name, version, line, code, fp, printsOf)
        // The closer release can lie beyond the first window (its advisories not asked yet).
        if (c.closest !== undefined && !adv.has(`${i.name}@${c.closest}`)) for (const [key, v] of await osvAdvisories([{ name: i.name, version: c.closest }], fetcher, errors)) adv.set(key, v)
        const check: VersionCheck = { result: c.result, lockfileVersion: version, compared: c.compared, ...(c.closest !== undefined ? { closest: c.closest, closestAdvisories: adv.get(`${i.name}@${c.closest}`) ?? null } : {}) }
        // The code matches another release whose advisories are known: the package is that release in every output
        // (inlined list, findings, CycloneDX); the lockfile's version stays in the check. Unknown advisories (a failed
        // lookup, in errors): the lockfile's version stays.
        const decided = check.result === 'closer' && check.closest !== undefined && Array.isArray(check.closestAdvisories)
        if (decided) { i.version = check.closest as string; i.how.push('fingerprints'); i.lockfileVersion = version }
        const affectedCloser = decided && (check.closestAdvisories as string[]).length > 0
        if (finding !== undefined) {
          finding.versionCheck = check
          if (affectedCloser) {
            finding.version = check.closest as string
            finding.advisories = check.closestAdvisories as string[]
            finding.recognizedBy = [...new Set([...(finding.recognizedBy ?? []), 'fingerprints'])]
          }
        } else if (affectedCloser) {
          r.findings.push({ package: i.name, version: check.closest as string, how: 'inlined', path: i.files[0] ?? '', advisories: check.closestAdvisories as string[], recognizedBy: [...new Set([...i.how, 'fingerprints'])], versionCheck: check })
        }
      } catch (e) { errors.push(`${r.extension.id}: ${i.name}@${version} not checked (${message(e)})`) }
    }
  }
}

/** Of `names`, those with any OSV advisory in npm (one querybatch per 500 names); null if that could not be read. */
async function namesWithAdvisories (names: string[], fetcher: Fetcher, errors: string[]): Promise<Set<string> | null> {
  const out = new Set<string>()
  for (let k = 0; k < names.length; k += 500) {
    const chunk = names.slice(k, k + 500)
    try {
      const res = await fetcher('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: chunk.map((name) => ({ package: { name, ecosystem: 'npm' } })) }) })
      if (res.status !== 200) { errors.push(`OSV: HTTP ${res.status}`); return null }
      const results = (JSON.parse(await res.text()) as { results?: Array<{ vulns?: unknown[] }> }).results
      if (!Array.isArray(results) || results.length !== chunk.length) { errors.push('OSV: short answer'); return null }
      chunk.forEach((name, j) => { if ((results[j]?.vulns ?? []).length > 0) out.add(name) })
    } catch (e) { errors.push(`OSV: ${message(e)}`); return null }
  }
  return out
}

/** A finding whose lockfile version the bundle's code contradicts, the closer release having no advisories at all. */
export const refuted = (f: ExtensionFinding): boolean => f.versionCheck?.result === 'closer' && f.versionCheck.closest !== f.version && Array.isArray(f.versionCheck.closestAdvisories) && f.versionCheck.closestAdvisories.length === 0

/** The major line: 2 for 2.x, 0.4 for 0.4.x (below 1.0 the minor version is the breaking one). */
const major = (v: string): string => { const [a = '', b = ''] = v.split('.'); return a === '0' ? `0.${b}` : a }

/** Per audit run: release lists, release times and extension publication dates, each fetched once. */
class RunCache {
  private readonly cache = new Map<string, Promise<unknown>>()
  constructor (private readonly fetcher: Fetcher) {}
  private once<T> (key: string, get: () => Promise<T>): Promise<T> {
    if (!this.cache.has(key)) this.cache.set(key, get())
    return this.cache.get(key) as Promise<T>
  }

  releases (name: string): Promise<string[] | null> { return this.once(`r\0${name}`, async () => await allReleases(name, this.fetcher)) }
  /** Which releases of `name` the extension could hold: not published after it (all, if either date is unknown; the
   * full registry document is fetched only when the extension's date is known). */
  async publishedFilter (name: string, e: Extension): Promise<(v: string) => boolean> {
    const until = await this.once(`p\0${e.id}@${e.version}`, async () => await extensionPublished(e.publisher, e.name, e.version, this.fetcher))
    if (until === null) return () => true
    return publishedBy(await this.once(`t\0${name}`, async () => await releaseTimes(name, this.fetcher)), until)
  }
}

/** --deep: inlined packages named without any version, with OSV advisories at all, looked for among their releases. */
async function searchVersions (items: Item[], results: ExtensionResult[], detection: Detection, fetcher: Fetcher, notes: string[], errors: string[], runCache: RunCache): Promise<void> {
  const fp = fingerprinting(detection)
  if (fp === null) { notes.push('--deep: the installed inlined-dependency-audit has no fingerprints'); return }
  const printsOf = fp.packagePrints(fetcher, fp.cachedBytes(null), notes)
  const unversioned = (i: InlinedFound): boolean => i.version === null && i.candidates === undefined
  const names = await namesWithAdvisories([...new Set(items.flatMap((x) => (x.inlined ?? []).filter(unversioned).map((i) => i.name)))], fetcher, errors)
  if (names === null) return
  // Per package name (shared by extensions): its releases worth comparing and their advisories.
  const perName = new Map<string, { all: string[], candidates: string[], adv: Map<string, string[] | null> } | null>()
  for (let k = 0; k < results.length; k++) {
    const r = results[k] as ExtensionResult
    const item = items[k] as Item
    for (const i of (item.inlined ?? []).filter(unversioned)) {
      if (!names.has(i.name)) continue
      try {
        if (!perName.has(i.name)) {
          const [all, ranges] = [await runCache.releases(i.name), await advisoryRanges(i.name, fetcher)]
          if (all === null || ranges === null) { errors.push(`${i.name}: releases or advisories not read (--deep)`); perName.set(i.name, null) } else {
            const candidates = searchCandidates(all, ranges)
            perName.set(i.name, { all, candidates, adv: await osvAdvisories(candidates.map((version) => ({ name: i.name, version })), fetcher, errors) })
          }
        }
        const data = perName.get(i.name)
        if (data == null) continue
        const code = [...new Set(i.files.map((x) => x.replace(/\.map$/, '')))].map((x) => item.read(x)).filter((x): x is string => x !== undefined)
        // Releases published after the extension cannot be in its bundle.
        const ok = await runCache.publishedFilter(i.name, r.extension)
        const found = await searchVersion(i.name, data.candidates.filter(ok), code, fp, printsOf, (v) => data.adv.get(`${i.name}@${v}`) ?? null)
        if ((found.result !== 'found' && found.result !== 'mixed') || found.closest === undefined) continue
        // The candidates are a few releases around the advisories' ranges; the bundle's release can lie between them
        // (Auto Rename Tag 0.1.10, 2022: closest candidate semver 7.5.1, a 2023 release; its lockfile had 7.3.5). So the
        // closest candidate is refined among the releases of its major line, as the version check does.
        const best = found.closest
        // Mixed: only when every close release is in best's major line (the refinement looks at that line only).
        if (found.result === 'mixed' && (found.close ?? []).some((v) => major(v) !== major(best))) continue
        const line = data.all.filter((v) => major(v) === major(best) && ok(v))
        const refined = await checkVersion(i.name, best, line, code, fp, printsOf)
        // Mixed candidates are only resolved by a clear refinement.
        if (found.result === 'mixed' && refined.result === 'unknown') continue
        const version = refined.result === 'closer' && refined.closest !== undefined ? refined.closest : best
        if (version !== best && !data.adv.has(`${i.name}@${version}`)) for (const [key, v] of await osvAdvisories([{ name: i.name, version }], fetcher, errors)) data.adv.set(key, v)
        const advisories = version === best && found.advisories !== undefined ? found.advisories : data.adv.get(`${i.name}@${version}`) ?? null
        // A clean or unknown result leaves the package without a version (the search is evidence, not proof).
        if (advisories === null || advisories.length === 0) continue
        const compared = new Set([...data.candidates.filter(ok), ...(refined.versions ?? [])]).size
        const search: VersionSearch = { result: 'found', compared, closest: version, close: version === best ? found.close : [version] }
        i.version = version
        i.how.push('fingerprints')
        r.findings.push({ package: i.name, version, how: 'inlined', path: i.files[0] ?? '', advisories, recognizedBy: [...i.how], versionSearch: search })
      } catch (e) { errors.push(`${r.extension.id}: ${i.name} not searched (${message(e)})`) }
    }
  }
}
