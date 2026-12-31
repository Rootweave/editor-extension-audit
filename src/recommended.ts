// The extensions a project recommends (.vscode/extensions.json "recommendations", as VS Code and its forks read it),
// fetched from Open VSX at their newest stable version and audited like .vsix files - for CI: "do the extensions this
// repository recommends ship or inline vulnerable npm packages?". Extensions only on Microsoft's Marketplace are not
// downloaded (its terms limit the use of its offerings to Microsoft's products); they are reported as not audited.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type { Fetcher } from './osv.js'
import { compareVersions, defaultBytes, type BytesFetcher } from './remedy.js'

/** JSON with comments and trailing commas (VS Code's settings format) -> JSON text. */
export function stripJsonc (text: string): string {
  let out = ''
  let i = 0
  const n = text.length
  while (i < n) {
    const c = text[i] as string
    if (c === '"') {
      // A string: copied as it is, escapes included.
      let j = i + 1
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      out += text.slice(i, j + 1)
      i = j + 1
      continue
    }
    // A line comment ends at any line terminator (LF, CR, U+2028, U+2029).
    if (c === '/' && text[i + 1] === '/') { while (i < n && !/[\n\r\u2028\u2029]/.test(text[i] as string)) i++; continue }
    if (c === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue }
    out += c
    i++
  }
  // Trailing commas before } or ] (outside strings: strings were copied whole, so a regex over the rest is safe only
  // outside them; done token-wise).
  let res = ''
  let inString = false
  for (let k = 0; k < out.length; k++) {
    const ch = out[k] as string
    if (inString) { res += ch; if (ch === '\\') { res += out[k + 1] ?? ''; k++ } else if (ch === '"') inString = false; continue }
    if (ch === '"') { inString = true; res += ch; continue }
    if (ch === ',') { let m = k + 1; while (m < out.length && /\s/.test(out[m] as string)) m++; if (out[m] === '}' || out[m] === ']') continue }
    res += ch
  }
  return res
}

/** The recommendations list of one file (`.vscode/extensions.json`, or a `.code-workspace` file's "extensions"):
 * throws if the file cannot be read as JSON with such a list where one is expected. */
function listIn (file: string, workspace: boolean, warnings: string[]): string[] {
  const text = readFileSync(file, 'utf8')
  // A file that cannot be read as intended is an error (a CI check must not pass on 0 extensions); a file without
  // recommendations recommends none.
  let doc: unknown
  try { doc = JSON.parse(stripJsonc(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text)) } catch { throw new Error(`${file}: not readable JSON`) }
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) throw new Error(`${file}: not a JSON object`)
  const holder = workspace ? (doc as { extensions?: unknown }).extensions : doc
  if (holder === undefined) return []
  if (typeof holder !== 'object' || holder === null) throw new Error(`${file}: "extensions" is not an object`)
  const list = (holder as { recommendations?: unknown }).recommendations
  if (list === undefined) return []
  if (!Array.isArray(list)) throw new Error(`${file}: "recommendations" is not a list`)
  const out: string[] = []
  for (const x of list) {
    if (typeof x === 'string' && /^[A-Za-z0-9][\w-]{0,127}\.[A-Za-z0-9][\w.-]{0,127}$/.test(x)) out.push(x.toLowerCase())
    else warnings.push(`${file}: ${JSON.stringify(x).slice(0, 80)} is not an extension id`)
  }
  return out
}

/**
 * The extension ids a project recommends (lowercased, valid publisher.name only): `.vscode/extensions.json` and the
 * `*.code-workspace` files in `dir` (or `dir` itself if it is a `.code-workspace` file). Null if there is none of
 * these; throws if one cannot be read as JSON with a recommendations list.
 */
export function recommendations (dir: string, warnings: string[] = []): string[] | null {
  const files: Array<[string, boolean]> = []
  if (/\.code-workspace$/.test(dir)) files.push([dir, true])
  else {
    const ext = join(dir, '.vscode', 'extensions.json')
    try { if (statSync(ext).isFile()) files.push([ext, false]) } catch {}
    let entries: string[] = []
    try { entries = readdirSync(dir).filter((e) => e.endsWith('.code-workspace')).sort() } catch {}
    for (const e of entries) files.push([join(dir, e), true])
  }
  if (files.length === 0) return null
  const out: string[] = []
  for (const [f, workspace] of files) {
    try { out.push(...listIn(f, workspace, warnings)) } catch (e) { if ((e as { code?: string }).code === 'ENOENT') continue; throw e }
  }
  return [...new Set(out)]
}

/** The newest stable .vsix of `id` on Open VSX (universal build); null with the reason in `notes` if not there. */
export async function openVsxLatest (id: string, fetcher: Fetcher, notes: string[], errors: string[], bytes: BytesFetcher = defaultBytes): Promise<{ version: string, bytes: Uint8Array } | null> {
  const dot = id.indexOf('.')
  const [ns, name] = [id.slice(0, dot), id.slice(dot + 1)]
  let res
  try { res = await fetcher(`https://open-vsx.org/api/${encodeURIComponent(ns)}/${encodeURIComponent(name)}/latest`) } catch (e) { errors.push(`${id}: Open VSX not read (${e instanceof Error ? e.message : String(e)})`); return null }
  if (res.status === 404) { notes.push(`${id}: not on Open VSX (not audited)`); return null }
  if (res.status !== 200) { errors.push(`${id}: Open VSX HTTP ${res.status}`); return null }
  let meta: { version?: unknown, preRelease?: unknown, files?: { download?: unknown } }
  try { meta = JSON.parse(await res.text()) as typeof meta } catch { errors.push(`${id}: Open VSX answer not JSON`); return null }
  if (meta.preRelease === true) {
    // "latest" is a pre-release: the newest stable version instead (newest first, at most 15 looked at).
    const base = `https://open-vsx.org/api/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`
    let versions: string[] = []
    try {
      const list = await fetcher(`${base}/versions?size=50`)
      if (list.status === 200) versions = Object.keys((JSON.parse(await list.text()) as { versions?: Record<string, unknown> }).versions ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v)).sort(compareVersions).reverse()
      else { errors.push(`${id}: Open VSX versions HTTP ${list.status}`); return null }
    } catch (e) { errors.push(`${id}: Open VSX versions not read (${e instanceof Error ? e.message : String(e)})`); return null }
    let stable: typeof meta | null = null
    for (const v of versions.slice(0, 15)) {
      try {
        const r = await fetcher(`${base}/${encodeURIComponent(v)}`)
        if (r.status !== 200) continue
        const m = JSON.parse(await r.text()) as typeof meta
        if (m.preRelease !== true) { stable = m; break }
      } catch {}
    }
    if (stable === null) { notes.push(`${id}: only pre-releases among the newest versions on Open VSX (not audited)`); return null }
    meta = stable
  }
  const url = meta.files?.download
  if (typeof meta.version !== 'string' || typeof url !== 'string' || !url.startsWith('https://open-vsx.org/')) { errors.push(`${id}: no download on Open VSX`); return null }
  let data: Uint8Array | null
  try { data = await bytes(url) } catch (e) { errors.push(`${id}@${meta.version}: .vsix not read (${e instanceof Error ? e.message : String(e)})`); return null }
  if (data === null) { errors.push(`${id}@${meta.version}: .vsix not read`); return null }
  return { version: meta.version, bytes: data }
}
