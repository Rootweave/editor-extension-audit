// What to update to: the newest stable version of an extension on Open VSX (its public API) for the installed build's
// platform (a pre-release only if the installed one is one), and what happens there to each finding: still affected
// (a copy of the package with one of the same advisories), no longer shipped, or fixed. Extensions only on Microsoft's
// Marketplace have no remedy here (its terms limit the use of its offerings to Microsoft's products).
import type { Extension } from './discover.js'
import { readVsix } from './vsix.js'
import { osvAdvisories, type Fetcher } from './osv.js'

export interface Remedy {
  /** The newest version on Open VSX (stable unless the installed one is a pre-release); null if none is newer. */
  newer: string | null
  registry: 'open-vsx'
  /** Open VSX marks the namespace as verified (its owner proved control of it). */
  verified: boolean
  /** Findings whose package the newer version ships with one of the same advisories. */
  stillAffected: string[]
  /** Findings whose package the newer version ships without those advisories but with other ones. */
  otherAdvisories: string[]
  notShipped: string[]
  /** Findings whose package the newer version ships with no advisories at all. */
  fixed: string[]
}

const SAFE = /^[A-Za-z0-9][\w.-]{0,127}$/

export type BytesFetcher = (url: string) => Promise<Uint8Array | null>

const MAX_VSIX = 300 * 1024 * 1024
const defaultBytes: BytesFetcher = async (url) => {
  const res = await fetch(url, { headers: { 'user-agent': 'editor-extension-audit' } })
  if (!res.ok || res.body === null) return null
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.length
    if (size > MAX_VSIX) return null
    chunks.push(chunk)
  }
  return new Uint8Array(Buffer.concat(chunks))
}

/** SemVer precedence (build metadata ignored). */
export function compareVersions (a: string, b: string): number {
  const [ca = '', pra] = a.split('+')[0]?.split(/-(.*)/s) ?? []
  const [cb = '', prb] = b.split('+')[0]?.split(/-(.*)/s) ?? []
  const pa = ca.split('.').map(Number); const pb = cb.split('.').map(Number)
  for (let i = 0; i < 3; i++) { const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d !== 0) return d }
  if (pra === undefined || prb === undefined) return pra === prb ? 0 : pra === undefined ? 1 : -1
  // Pre-release identifiers: numeric ones numerically (next.10 after next.9) and before text ones, others as text.
  const xa = pra.split('.'); const xb = prb.split('.')
  for (let i = 0; i < Math.max(xa.length, xb.length); i++) {
    const u = xa[i]; const v = xb[i]
    if (u === undefined || v === undefined) return u === undefined ? -1 : 1
    const nu = /^\d+$/.test(u); const nv = /^\d+$/.test(v)
    if (nu && nv) { const d = Number(u) - Number(v); if (d !== 0) return d; continue }
    if (nu !== nv) return nu ? -1 : 1
    if (u !== v) return u < v ? -1 : 1
  }
  return 0
}

/** x.y.z with an optional pre-release and build (what compareVersions orders; others are left out). */
const isSemver = (v: string): boolean => /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(v)

type Meta = { version?: unknown, preRelease?: unknown, verified?: unknown, files?: { download?: unknown } }

/** Null if the extension is not on Open VSX or what is there cannot be read (reason in `notes`). */
export async function openVsxRemedy (ext: Extension, affected: Array<{ package: string, version: string, advisories: string[] }>, fetcher: Fetcher, notes: string[], bytes: BytesFetcher = defaultBytes): Promise<Remedy | null> {
  const { publisher, name } = ext
  if (!SAFE.test(publisher) || !SAFE.test(name) || (ext.targetPlatform !== undefined && !SAFE.test(ext.targetPlatform))) return null
  const base = `https://open-vsx.org/api/${encodeURIComponent(publisher)}/${encodeURIComponent(name)}`
  const at = (version: string): string => `${base}/${ext.targetPlatform !== undefined ? `${encodeURIComponent(ext.targetPlatform)}/` : ''}${encodeURIComponent(version)}`
  const getJson = async (url: string): Promise<{ status: number, body: unknown }> => {
    const res = await fetcher(url)
    if (res.status !== 200) return { status: res.status, body: undefined }
    try { return { status: 200, body: JSON.parse(await res.text()) } } catch { return { status: 0, body: undefined } }
  }
  const list = await getJson(`${base}/versions?size=50`)
  if (list.status === 404) { notes.push(`${ext.id}: not on Open VSX`); return null }
  const versions = Object.keys((list.body as { versions?: Record<string, unknown> } | undefined)?.versions ?? {})
  if (list.status !== 200 || versions.length === 0) { notes.push(`${ext.id}: Open VSX versions not read (HTTP ${list.status})`); return null }
  // Newest first; the first newer one that is stable (or any, for an installed pre-release) and built for this platform.
  let meta: Meta | null = null
  let verified = false
  let probes = 0
  for (const v of versions.filter((x) => isSemver(x) && compareVersions(x, ext.version) > 0).sort((a, b) => compareVersions(b, a))) {
    // Probes run out: whether a newer stable version exists is not known (not "none").
    if (++probes > 15) { notes.push(`${ext.id}: no stable newer version among the 15 newest on Open VSX; not looked further`); return null }
    const m = await getJson(at(v))
    if (m.status === 404) continue
    if (m.status !== 200) { notes.push(`${ext.id}@${v}: Open VSX HTTP ${m.status}`); return null }
    const mm = m.body as Meta
    if (mm.preRelease === true && ext.preRelease !== true) continue
    verified = mm.verified === true
    meta = mm
    break
  }
  // A full page (50) of versions all newer than the installed one: older newer versions were not listed (unknown).
  if (meta === null && versions.length >= 50 && !versions.some((x) => isSemver(x) && compareVersions(x, ext.version) <= 0)) { notes.push(`${ext.id}: no stable newer version among the 50 newest on Open VSX; not looked further`); return null }
  if (meta === null) return { newer: null, registry: 'open-vsx', verified, stillAffected: affected.map((f) => `${f.package}@${f.version}`), otherAdvisories: [], notShipped: [], fixed: [] }
  const newer = String(meta.version)
  const url = meta.files?.download
  if (typeof url !== 'string' || !url.startsWith('https://open-vsx.org/')) { notes.push(`${ext.id}@${newer}: no download on Open VSX`); return null }
  const vsix = await bytes(url)
  if (vsix === null) { notes.push(`${ext.id}@${newer}: .vsix not read`); return null }
  const names = new Set(affected.map((f) => f.package))
  const copies = readVsix(vsix, notes).shipped.filter((p) => names.has(p.name))
  const errors: string[] = []
  const adv = await osvAdvisories(copies.map((p) => ({ name: p.name, version: p.version })), fetcher, errors)
  if (errors.length > 0) { notes.push(...errors.map((e) => `${ext.id}@${newer}: ${e}`)); return null }
  const out: Remedy = { newer, registry: 'open-vsx', verified, stillAffected: [], otherAdvisories: [], notShipped: [], fixed: [] }
  for (const f of affected) {
    const mine = copies.filter((p) => p.name === f.package)
    const key = `${f.package}@${f.version}`
    if (mine.length === 0) out.notShipped.push(key)
    else if (mine.some((p) => (adv.get(`${p.name}@${p.version}`) ?? []).some((a) => f.advisories.includes(a)))) out.stillAffected.push(key)
    else if (mine.some((p) => (adv.get(`${p.name}@${p.version}`) ?? []).length > 0)) out.otherAdvisories.push(key)
    else out.fixed.push(key)
  }
  return out
}
