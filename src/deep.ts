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
export async function checkVersion (name: string, version: string, line: string[], code: string[], fp: Fingerprinting, printsOf: (name: string, version: string) => Promise<{ prints: Set<number> } | null>): Promise<{ result: VersionCheck['result'], closest?: string, compared: number }> {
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
  for (let i = lo; i <= hi; i++) await score(line[i] as string)
  const bestIndex = (): number => {
    let b = -1
    for (let i = lo; i <= hi; i++) {
      const x = scores.get(line[i] as string)
      const y = b < 0 ? null : scores.get(line[b] as string)
      if (x != null && (y == null || x.matched > y.matched || (x.matched === y.matched && x.share > y.share))) b = i
    }
    return b
  }
  for (let k = 0; k < EXTEND; k++) {
    const b = bestIndex()
    if (b === lo && lo > 0) { const from = Math.max(0, lo - WINDOW); for (let i = from; i < lo; i++) await score(line[i] as string); lo = from } else if (b === hi && hi < line.length - 1) { const to = Math.min(line.length - 1, hi + WINDOW); for (let i = hi + 1; i <= to; i++) await score(line[i] as string); hi = to } else break
  }
  const scored = line.slice(lo, hi + 1).map((v) => scores.get(v)).filter((x): x is { version: string, matched: number, share: number } => x != null)
  const mine = scored.find((s) => s.version === version)
  if (mine === undefined) return { result: 'unknown', compared: scored.length }
  const best = [...scored].sort((a, b) => b.matched - a.matched || b.share - a.share)[0] as { version: string, matched: number, share: number }
  // Clearly better: more of the bundle's code matched, or as much with a clearly larger share of the release's own code
  // (an older release whose code the lockfile's version extends matches as many fingerprints, but all of them).
  // A bundle holding only part of a package matches small releases with larger shares: the share rule needs the closer
  // release almost whole; the count rule needs a few fingerprints more (small packages have few).
  const better = (best.matched > mine.matched * MARGIN && best.matched - mine.matched >= MIN_MORE) || (best.matched >= mine.matched && best.share >= WHOLE && best.share >= mine.share + SHARE_GAP)
  // The package must be there to say anything: confirmed needs the lockfile's version, closer the closer release, at
  // least half present.
  if (best.version === version || !better) return { result: mine.share >= CONFIRM ? 'confirmed' : 'unknown', compared: scored.length }
  if (best.share < CONFIRM) return { result: 'unknown', compared: scored.length }
  return { result: 'closer', closest: best.version, compared: scored.length }
}
