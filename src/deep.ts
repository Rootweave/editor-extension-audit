// The version check: inlined versions that come from the extension repository's lockfile, by code fingerprints
// (@rootweave/inlined-dependency-audit's winnowing): the bundle is compared with the lockfile's version and with up to 5
// published releases on each side of it in the same major line. The lockfile describes the extension's own build; a
// bundle copied in prebuilt from a dependency (a language server) was built with that dependency's lockfile, and its
// copy can be another version.
import type { Fetcher } from './osv.js'
import { compareVersions } from './remedy.js'

/** The parts of @rootweave/inlined-dependency-audit used for fingerprints. */
export interface Fingerprinting {
  fingerprints: (code: string) => Set<number>
  containment: (pkg: Set<number>, bundle: Set<number>, minimum?: number) => { share: number, matched: number, total: number }
  packagePrints: (fetcher: Fetcher, bytes: (url: string) => Promise<Uint8Array | null>, notes: string[]) => (name: string, version: string) => Promise<{ prints: Set<number> } | null>
  cachedBytes: (dir: string | null) => (url: string) => Promise<Uint8Array | null>
}

export interface VersionCheck {
  /** confirmed: the lockfile's version matches best; closer: another release matches clearly better; unknown: cannot
   * tell (the package's code is not found well enough, or releases could not be read). */
  result: 'confirmed' | 'closer' | 'unknown'
  /** The version the lockfile pins (for a finding raised by the check, the finding's version is the closer one). */
  lockfileVersion: string
  /** For "closer": the release whose code matches best. */
  closest?: string
  /** For "closer": that release's advisories (null: not known). */
  closestAdvisories?: string[] | null
  /** Releases compared. */
  compared: number
}

const WINDOW = 5
/** How many more windows the search may extend while the best match is at its edge. */
const EXTEND = 4
/** "Clearly better": more matched fingerprints than the lockfile's version by this factor. */
const MARGIN = 1.005
/** Below this share of its fingerprints in the bundle, the lockfile's version is not confirmed. */
const CONFIRM = 0.5
/** A share of the release's fingerprints larger by this much also counts as clearly better. */
const SHARE_GAP = 0.1
/** ...and that release almost whole in the bundle. */
const WHOLE = 0.9
/** At least this many more matched fingerprints for the count rule. */
const MIN_MORE = 3

/** Runs `fn` over `items`, at most `n` at a time (tarball downloads in parallel). */
async function pool<T> (items: T[], n: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (next < items.length) await fn(items[next++] as T) }))
}
const PARALLEL = 6

const major = (v: string): string => { const [a = '', b = ''] = v.split('.'); return a === '0' ? `0.${b}` : a }

/** The stable releases in `version`'s major line, sorted (null: not readable, or `version` not among them). */
export async function releaseLine (name: string, version: string, fetcher: Fetcher): Promise<string[] | null> {
  if (!/^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9_.~-][\w.~-]*$/i.test(name)) return null
  const res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
  if (res.status !== 200) return null
  let doc: { versions?: Record<string, unknown> }
  try { doc = JSON.parse(await res.text()) as typeof doc } catch { return null }
  const line = Object.keys(doc.versions ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v) && major(v) === major(version)).sort(compareVersions)
  return line.includes(version) ? line : null
}

/** The releases first compared with `version`: itself and up to WINDOW on each side (from its release line). */
export const nearby = (line: string[], version: string): string[] => { const at = line.indexOf(version); return at < 0 ? [] : line.slice(Math.max(0, at - WINDOW), at + WINDOW + 1) }

/** Kept for callers: the releases near `version` in its line. */
export async function nearbyReleases (name: string, version: string, fetcher: Fetcher): Promise<string[] | null> {
  const line = await releaseLine(name, version, fetcher)
  return line === null ? null : nearby(line, version)
}

/**
 * Checks `version` of `name` against the bundle code `code` (the files holding the package), among the releases of its
 * line (`line`, sorted): first WINDOW on each side; while the best match is at the edge of the releases compared, up
 * to EXTEND more windows that way (the bundle's version can lie further off).
 */
export async function checkVersion (name: string, version: string, line: string[], code: string[], fp: Fingerprinting, printsOf: (name: string, version: string) => Promise<{ prints: Set<number> } | null>): Promise<{ result: VersionCheck['result'], closest?: string, compared: number, versions?: string[] }> {
  const at = line.indexOf(version)
  if (code.length === 0 || at < 0) return { result: 'unknown', compared: 0 }
  const bundle = new Set<number>()
  for (const c of code) for (const h of fp.fingerprints(c)) bundle.add(h)
  const scores = new Map<string, { version: string, matched: number, share: number } | null>()
  const score = async (v: string): Promise<void> => {
    if (scores.has(v)) return
    const p = await printsOf(name, v)
    const c = p === null ? null : fp.containment(p.prints, bundle, 20)
    scores.set(v, c !== null && c.total >= 20 ? { version: v, matched: c.matched, share: c.share } : null)
  }
  let lo = Math.max(0, at - WINDOW)
  let hi = Math.min(line.length - 1, at + WINDOW)
  await pool(line.slice(lo, hi + 1), PARALLEL, score)
  const bestIndex = (): number => {
    let b = -1
    for (let i = lo; i <= hi; i++) {
      const x = scores.get(line[i] as string)
      const y = b < 0 ? null : scores.get(line[b] as string)
      // Ties: the release nearer the lockfile's (a tie at the window's edge must not extend the search).
      if (x != null && (y == null || x.matched > y.matched || (x.matched === y.matched && (x.share > y.share || (x.share === y.share && Math.abs(i - at) < Math.abs(b - at)))))) b = i
    }
    return b
  }
  for (let k = 0; k < EXTEND; k++) {
    const b = bestIndex()
    if (b === lo && lo > 0) { const from = Math.max(0, lo - WINDOW); await pool(line.slice(from, lo), PARALLEL, score); lo = from } else if (b === hi && hi < line.length - 1) { const to = Math.min(line.length - 1, hi + WINDOW); await pool(line.slice(hi + 1, to + 1), PARALLEL, score); hi = to } else break
  }
  const scored = line.slice(lo, hi + 1).map((v) => scores.get(v)).filter((x): x is { version: string, matched: number, share: number } => x != null)
  const versions = scored.map((x) => x.version)
  const mine = scored.find((s) => s.version === version)
  if (mine === undefined) return { result: 'unknown', compared: scored.length, versions }
  const best = [...scored].sort((a, b) => b.matched - a.matched || b.share - a.share)[0] as { version: string, matched: number, share: number }
  // Clearly better: more of the bundle's code matched, or as much with a clearly larger share of the release's own code
  // (an older release whose code the lockfile's version extends matches as many fingerprints, but all of them).
  // A bundle holding only part of a package matches small releases with larger shares: the share rule needs the closer
  // release almost whole; the count rule needs a few fingerprints more (small packages have few).
  const better = (best.matched > mine.matched * MARGIN && best.matched - mine.matched >= MIN_MORE) || (best.matched >= mine.matched && best.share >= WHOLE && best.share >= mine.share + SHARE_GAP)
  // The package must be there to say anything: confirmed needs the lockfile's version, closer the closer release, at
  // least half present.
  if (best.version === version || !better) {
    // Confirmed only if no other release matches as well (identical code in several releases cannot confirm one).
    const tie = scored.some((x) => x.version !== version && x.matched >= mine.matched && x.share >= mine.share)
    return { result: mine.share >= CONFIRM && !tie ? 'confirmed' : 'unknown', compared: scored.length, versions }
  }
  if (best.share < CONFIRM) return { result: 'unknown', compared: scored.length, versions }
  return { result: 'closer', closest: best.version, compared: scored.length, versions }
}

/** The result of looking for an unversioned inlined package's release by fingerprints (--deep). */
export interface VersionSearch {
  /** found: the best-matching release, every release that matches about as well sharing advisories with it;
   * mixed: releases with and without those advisories match about as well; unknown: the code is not found well. */
  result: 'found' | 'mixed' | 'unknown'
  /** For found/mixed: the best-matching release and those about as good. */
  closest?: string
  close?: string[]
  /** Releases compared. */
  compared: number
}

type OsvRange = { type?: string, events?: Array<{ introduced?: string, fixed?: string, last_affected?: string }> }

/**
 * Releases worth comparing for `name` when its version is not known at all: around every affected range of its
 * advisories (the release before the range, its first release, its last affected one, its fix) and the newest release
 * of each major line;
 * at most `cap`. `ranges`: the advisories' ranges for this package.
 */
export function searchCandidates (all: string[], ranges: OsvRange[], cap = 24): string[] {
  const sorted = all.filter((v) => /^\d+\.\d+\.\d+$/.test(v)).sort(compareVersions)
  const before = (v: string): string | undefined => { let b: string | undefined; for (const x of sorted) { if (compareVersions(x, v) < 0) b = x; else break } return b }
  const after = (v: string): string | undefined => sorted.find((x) => compareVersions(x, v) > 0)
  // Per range, its boundary releases on both sides: before its start, its start, its last affected release and the
  // first one after it (the fix, or the release after last_affected).
  const perRange: string[][] = []
  for (const r of ranges) {
    if (r.type !== 'SEMVER') continue
    const own = new Set<string>()
    for (const e of r.events ?? []) {
      if (e.introduced !== undefined && e.introduced !== '0') { if (sorted.includes(e.introduced)) own.add(e.introduced); const b = before(e.introduced); if (b !== undefined) own.add(b) }
      if (e.fixed !== undefined) { const b = before(e.fixed); if (b !== undefined) own.add(b); if (sorted.includes(e.fixed)) own.add(e.fixed); else { const a = after(e.fixed); if (a !== undefined) own.add(a) } }
      if (e.last_affected !== undefined) { if (sorted.includes(e.last_affected)) own.add(e.last_affected); const a = after(e.last_affected); if (a !== undefined) own.add(a) }
    }
    if (own.size > 0) perRange.push([...own].sort(compareVersions).reverse())
  }
  // Always the newest release of each major line; then the ranges' boundaries in turn (newest ranges first), so that a
  // cap does not drop old ranges entirely.
  const out = new Set<string>()
  const newestPerMajor = new Map<string, string>()
  for (const v of sorted) newestPerMajor.set(major(v), v)
  for (const v of [...newestPerMajor.values()].reverse()) if (out.size < cap) out.add(v)
  perRange.sort((a, b) => compareVersions(b[0] as string, a[0] as string))
  for (let k = 0; out.size < cap && perRange.some((r) => r.length > k); k++) for (const r of perRange) { const v = r[k]; if (v !== undefined && out.size < cap) out.add(v) }
  return [...out].sort(compareVersions)
}

/**
 * Compares the bundle code with `candidates` of `name` and decides with `advisoriesOf` (the candidates' advisories):
 * "about as good" = within MARGIN of the best by matched fingerprints (or the same matched count).
 */
export async function searchVersion (name: string, candidates: string[], code: string[], fp: Fingerprinting, printsOf: (name: string, version: string) => Promise<{ prints: Set<number> } | null>, advisoriesOf: (version: string) => string[] | null): Promise<VersionSearch & { advisories?: string[] }> {
  if (code.length === 0 || candidates.length === 0) return { result: 'unknown', compared: 0 }
  const bundle = new Set<number>()
  for (const c of code) for (const h of fp.fingerprints(c)) bundle.add(h)
  const scored: Array<{ version: string, matched: number, share: number }> = []
  await pool(candidates, PARALLEL, async (v) => {
    const p = await printsOf(name, v)
    if (p === null) return
    const c = fp.containment(p.prints, bundle, 20)
    if (c.total >= 20) scored.push({ version: v, matched: c.matched, share: c.share })
  })
  scored.sort((a, b) => compareVersions(a.version, b.version))
  const best = [...scored].sort((a, b) => b.matched - a.matched || b.share - a.share)[0]
  if (best === undefined || best.share < CONFIRM) return { result: 'unknown', compared: scored.length }
  // About as good: not clearly worse than the best by the rules of checkVersion.
  const close = scored.filter((s) => s.version === best.version || !((best.matched > s.matched * MARGIN && best.matched - s.matched >= MIN_MORE) || (best.matched >= s.matched && best.share >= WHOLE && best.share >= s.share + SHARE_GAP)))
  const adv = close.map((s) => advisoriesOf(s.version))
  if (adv.some((a) => a === null)) return { result: 'unknown', compared: scored.length }
  const shared = (adv[0] as string[]).filter((id) => adv.every((a) => (a as string[]).includes(id)))
  const closeVersions = close.map((s) => s.version).sort(compareVersions)
  if (shared.length === 0) return { result: adv.every((a) => (a as string[]).length === 0) ? 'found' : 'mixed', closest: best.version, close: closeVersions, compared: scored.length }
  return { result: 'found', closest: best.version, close: closeVersions, compared: scored.length, advisories: shared }
}

/** All stable releases of `name` (null: not readable). */
export async function allReleases (name: string, fetcher: Fetcher): Promise<string[] | null> {
  if (!/^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9_.~-][\w.~-]*$/i.test(name)) return null
  const res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
  if (res.status !== 200) return null
  try { return Object.keys((JSON.parse(await res.text()) as { versions?: Record<string, unknown> }).versions ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v)).sort(compareVersions) } catch { return null }
}

/** The SEMVER ranges of `name`'s OSV advisories in npm (null: not readable). */
export async function advisoryRanges (name: string, fetcher: Fetcher): Promise<OsvRange[] | null> {
  const ranges: OsvRange[] = []
  let token: string | undefined
  for (let page = 0; page < 10; page++) {
    let res
    try { res = await fetcher('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name, ecosystem: 'npm' }, ...(token !== undefined ? { page_token: token } : {}) }) }) } catch { return null }
    if (res.status !== 200) return null
    let j: { vulns?: Array<{ affected?: Array<{ package?: { name?: string, ecosystem?: string }, ranges?: OsvRange[] }> }>, next_page_token?: string }
    try { j = JSON.parse(await res.text()) as typeof j } catch { return null }
    for (const v of j.vulns ?? []) for (const a of v.affected ?? []) if (a.package?.name === name && a.package.ecosystem === 'npm') ranges.push(...(a.ranges ?? []))
    token = j.next_page_token
    if (token === undefined) return ranges
  }
  return null
}

/** Publication times of `name`'s releases (the registry's full document; null if not readable or too large). */
export async function releaseTimes (name: string, fetcher: Fetcher): Promise<Map<string, number> | null> {
  if (!/^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9_.~-][\w.~-]*$/i.test(name)) return null
  let res
  try { res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}`) } catch { return null }
  if (res.status !== 200) return null
  try {
    const text = await res.text()
    if (text.length > 64 * 1024 * 1024) return null
    const time = (JSON.parse(text) as { time?: Record<string, unknown> }).time ?? {}
    const out = new Map<string, number>()
    for (const [v, t] of Object.entries(time)) { const ms = typeof t === 'string' ? Date.parse(t) : NaN; if (Number.isFinite(ms)) out.set(v, ms) }
    return out
  } catch { return null }
}

/** When an extension version was published on Open VSX (ms; null if not known). */
export async function extensionPublished (publisher: string, name: string, version: string, fetcher: Fetcher): Promise<number | null> {
  if (![publisher, name, version].every((x) => /^[\w.+-]{1,128}$/.test(x))) return null
  try {
    const res = await fetcher(`https://open-vsx.org/api/${encodeURIComponent(publisher)}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`)
    if (res.status !== 200) return null
    const ms = Date.parse(String((JSON.parse(await res.text()) as { timestamp?: unknown }).timestamp))
    return Number.isFinite(ms) ? ms : null
  } catch { return null }
}

/** A bundle cannot hold a release published after the extension (two days of slack for clocks and publishing). */
export const publishedBy = (times: Map<string, number> | null, until: number | null) => (v: string): boolean => {
  if (times === null || until === null) return true
  const t = times.get(v)
  return t === undefined || t <= until + 2 * 24 * 3600 * 1000
}
