// What to update to: the newest version of an extension on Open VSX (its public API), and which of the packages with
// advisories that version still ships. Extensions not on Open VSX (most of Microsoft's) have no remedy here yet.
import { readVsix } from './vsix.js'
import { osvAdvisories, type Fetcher } from './osv.js'

export interface Remedy {
  /** The newest version on Open VSX, and where it came from. */
  latest: string
  registry: 'open-vsx'
  /**
   * The findings (name@version as installed) that the newest version still has: a copy of the package (any version)
   * with one of the same advisories.
   */
  stillAffected: string[]
}

const SAFE = /^[A-Za-z0-9][\w.-]{0,127}$/

export type BytesFetcher = (url: string) => Promise<Uint8Array | null>

const defaultBytes: BytesFetcher = async (url) => {
  const res = await fetch(url, { headers: { 'user-agent': 'editor-extension-audit' } })
  if (!res.ok) return null
  const len = Number(res.headers.get('content-length') ?? 0)
  if (len > 300 * 1024 * 1024) return null
  return new Uint8Array(await res.arrayBuffer())
}

/** Null if the extension is not on Open VSX or its newest version cannot be read (reason in `notes`). */
export async function openVsxRemedy (publisher: string, name: string, version: string, affected: Array<{ package: string, version: string, advisories: string[] }>, fetcher: Fetcher, notes: string[], bytes: BytesFetcher = defaultBytes): Promise<Remedy | null> {
  const ids = (f: { package: string, version: string }): string => `${f.package}@${f.version}`
  if (!SAFE.test(publisher) || !SAFE.test(name)) return null
  const res = await fetcher(`https://open-vsx.org/api/${encodeURIComponent(publisher)}/${encodeURIComponent(name)}`)
  if (res.status === 404) { notes.push(`${publisher}.${name}: not on Open VSX`); return null }
  if (res.status !== 200) { notes.push(`${publisher}.${name}: Open VSX HTTP ${res.status}`); return null }
  let meta: { version?: unknown, files?: { download?: unknown } }
  try { meta = JSON.parse(await res.text()) } catch { notes.push(`${publisher}.${name}: Open VSX answer not JSON`); return null }
  const latest = meta.version
  const url = meta.files?.download
  if (typeof latest !== 'string' || typeof url !== 'string' || !url.startsWith('https://open-vsx.org/')) { notes.push(`${publisher}.${name}: no download on Open VSX`); return null }
  if (latest === version) return { latest, registry: 'open-vsx', stillAffected: affected.map(ids) }
  const vsix = await bytes(url)
  if (vsix === null) { notes.push(`${publisher}.${name}@${latest}: .vsix not read`); return null }
  const names = new Set(affected.map((f) => f.package))
  const copies = readVsix(vsix, notes).shipped.filter((p) => names.has(p.name))
  const errors: string[] = []
  const adv = await osvAdvisories(copies.map((p) => ({ name: p.name, version: p.version })), fetcher, errors)
  if (errors.length > 0) { notes.push(...errors.map((e) => `${publisher}.${name}@${latest}: ${e}`)); return null }
  const still = affected.filter((f) => copies.some((p) => p.name === f.package && (adv.get(`${p.name}@${p.version}`) ?? []).some((a) => f.advisories.includes(a))))
  return { latest, registry: 'open-vsx', stillAffected: still.map(ids) }
}
