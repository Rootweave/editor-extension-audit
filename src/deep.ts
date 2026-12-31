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
  /** For "closer": the release whose code matches best. */
  closest?: string
  /** For "closer": whether that release has one of the finding's advisories too (null: not known). */
  closestAffected?: boolean | null
  /** Releases compared. */
  compared: number
}

const WINDOW = 5
/** "Clearly better": more matched fingerprints than the lockfile's version by this factor. */
const MARGIN = 1.005
/** Below this share of its fingerprints in the bundle, the lockfile's version is not confirmed. */
const CONFIRM = 0.5

const major = (v: string): string => { const [a = '', b = ''] = v.split('.'); return a === '0' ? `0.${b}` : a }

/** The releases to compare with `version`: itself and up to WINDOW stable releases on each side in its major line. */
export async function nearbyReleases (name: string, version: string, fetcher: Fetcher): Promise<string[] | null> {
  if (!/^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9_.~-][\w.~-]*$/i.test(name)) return null
  const res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
  if (res.status !== 200) return null
  let doc: { versions?: Record<string, unknown> }
  try { doc = JSON.parse(await res.text()) as typeof doc } catch { return null }
  const line = Object.keys(doc.versions ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v) && major(v) === major(version)).sort(compareVersions)
  const at = line.indexOf(version)
  if (at < 0) return null
  return line.slice(Math.max(0, at - WINDOW), at + WINDOW + 1)
}

/**
 * Checks `version` of `name` against the bundle code `code` (the files holding the package). `advisoriesOf` gives a
 * release's advisory ids (null: not known).
 */
export async function checkVersion (name: string, version: string, code: string[], advisories: string[], fp: Fingerprinting, printsOf: (name: string, version: string) => Promise<{ prints: Set<number> } | null>, fetcher: Fetcher, advisoriesOf: (name: string, version: string) => Promise<string[] | null>): Promise<VersionCheck> {
  const releases = await nearbyReleases(name, version, fetcher)
  if (releases === null || code.length === 0) return { result: 'unknown', compared: 0 }
  const bundle = new Set<number>()
  for (const c of code) for (const h of fp.fingerprints(c)) bundle.add(h)
  const scored: Array<{ version: string, matched: number, share: number }> = []
  for (const v of releases) {
    const p = await printsOf(name, v)
    if (p === null) continue
    const c = fp.containment(p.prints, bundle, 20)
    if (c.total >= 20) scored.push({ version: v, matched: c.matched, share: c.share })
  }
  const mine = scored.find((s) => s.version === version)
  if (mine === undefined || mine.share < CONFIRM) return { result: 'unknown', compared: scored.length }
  const best = [...scored].sort((a, b) => b.matched - a.matched || b.share - a.share)[0] as { version: string, matched: number }
  if (best.version === version || best.matched <= mine.matched * MARGIN) return { result: 'confirmed', compared: scored.length }
  const ids = await advisoriesOf(name, best.version)
  return { result: 'closer', closest: best.version, closestAffected: ids === null ? null : ids.some((id) => advisories.includes(id)), compared: scored.length }
}
