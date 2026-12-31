// Per extension: the npm packages it ships (node_modules) and those inlined into its own files (bundled; from
// @rootweave/inlined-dependency-audit's detection when that package is installed), with their OSV advisories.
import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type { Extension } from './discover.js'
import { inlinedPackages, loadDetection, type Detection, type InlinedFound } from './inlined.js'
import { osvAdvisories, type Fetcher } from './osv.js'
import { openVsxRemedy, type BytesFetcher, type Remedy } from './remedy.js'
import { readVsix, type VsixContents } from './vsix.js'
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
}

interface Item { extension: Extension, shipped: ShippedPackage[], inlined: InlinedFound[] | null }

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e))

/** The installed extensions (folders): shipped and inlined packages, advisories, remedies. */
export async function auditExtensions (extensions: Extension[], options: AuditOptions = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as Fetcher)
  const detection = options.detection === undefined ? await loadDetection() : options.detection
  const warnings: string[] = []
  const errors: string[] = []
  const notes: string[] = []
  const items: Item[] = []
  for (const e of extensions) {
    const shipped = shippedPackages(e.path, warnings)
    let inlined: InlinedFound[] | null = null
    if (detection !== null) {
      try { inlined = await inlinedPackages(e, manifestOf(e.path), detection, fetcher, notes, errors) } catch (err) { warnings.push(`${e.id}: inlined packages not read (${message(err)})`) }
    }
    items.push({ extension: e, shipped, inlined })
  }
  return await finish(items, detection, fetcher, options, warnings, errors, notes)
}

/** .vsix files (path and bytes): the same audit without unpacking them. Unreadable files are reported in `warnings`
 * (and make the result incomplete). */
export async function auditVsix (files: Array<{ path: string, bytes: Uint8Array }>, options: AuditOptions = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as Fetcher)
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
    const extension: Extension = { id: `${v.publisher}.${v.name}`.toLowerCase(), publisher: v.publisher, name: v.name, version: v.version, path: f.path, editor: 'vsix' }
    let inlined: InlinedFound[] | null = null
    if (detection !== null) {
      try { inlined = await inlinedPackages(extension, v.manifest, detection, fetcher, notes, errors, v.files) } catch (err) { warnings.push(`${f.path}: inlined packages not read (${message(err)})`) }
    }
    items.push({ extension, shipped: v.shipped, inlined })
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
        if (ids.length > 0) findings.push({ package: i.name, version: i.version, how: 'inlined', path, advisories: ids, recognizedBy: i.how })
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
  // Remedies: the newest version on Open VSX, and what happens there to each finding (inlined ones through the same
  // detection on the newer .vsix).
  if (options.remedy !== false) {
    for (const r of results) {
      if (r.findings.length === 0) continue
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
      try { r.remedy = await openVsxRemedy(r.extension, r.findings.map((f) => ({ package: f.package, version: f.version, advisories: f.advisories, how: f.how })), fetcher, notes, options.bytes, inlinedOf) } catch (e) { notes.push(`${r.extension.id}: ${message(e)}`); r.remedy = null }
    }
  }
  return { extensions: results, warnings: [...warnings, ...errors], notes, incomplete: errors.length > 0, inlinedDetection: detection !== null }
}
