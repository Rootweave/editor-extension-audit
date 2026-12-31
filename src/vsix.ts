// A .vsix file (a zip): the extension's manifest (extension/package.json) and the npm packages it ships
// (extension/node_modules/**/package.json), without unpacking it.
import { readZip } from './zip.js'
import { packageOf, packageRootOf, stripBom, type ShippedPackage } from './shipped.js'

export interface VsixContents {
  publisher: string
  name: string
  version: string
  /** extension/package.json as read. */
  manifest: Record<string, unknown>
  shipped: ShippedPackage[]
  /** With `withFiles`: the extension's own code (.js, .cjs, .mjs, their .map files, package.json files outside
   * node_modules), relative to extension/, for inlined-package detection. Empty otherwise. */
  files: Map<string, string>
}

// The files inlined-package detection reads (as @rootweave/inlined-dependency-audit's packageFiles does).
const CODE = /\.(c|m)?js(\.map)?$|(^|\/)package\.json$/

/**
 * Reads a .vsix: the manifest and the shipped package roots (and with `withFiles` the extension's own code files);
 * other entries are not decompressed. Each entry at most 32 MB (as inlined-dependency-audit reads files), all at most 256 MB.
 */
export function readVsix (bytes: Uint8Array, warnings: string[] = [], withFiles = false): VsixContents {
  let manifest: Record<string, unknown> = {}
  const shipped: ShippedPackage[] = []
  const files = new Map<string, string>()
  const skipped: string[] = []
  const own = (rel: string): boolean => withFiles && CODE.test(rel) && !/(^|\/)node_modules\//.test(rel)
  const want = (name: string): boolean => name === 'extension/package.json' || (name.startsWith('extension/') && (packageRootOf(name.slice('extension/'.length)) !== null || own(name.slice('extension/'.length))))
  for (const { name, data } of readZip(bytes, { want, maxEntry: 32 * 1024 * 1024, maxTotal: 256 * 1024 * 1024, skipped })) {
    const rel = name.slice('extension/'.length)
    const text = Buffer.from(data).toString('utf8')
    if (rel === 'package.json') {
      try { const m = JSON.parse(stripBom(text)) as unknown; if (typeof m === 'object' && m !== null && !Array.isArray(m)) manifest = m as Record<string, unknown> } catch { warnings.push('extension/package.json: not JSON') }
      if (withFiles) files.set(rel, text)
      continue
    }
    if (own(rel)) { files.set(rel, text); continue }
    const root = packageRootOf(rel)
    if (root === null) continue
    const pkg = packageOf(text, root, warnings)
    if (pkg !== null) shipped.push(pkg)
  }
  for (const n of skipped) warnings.push(`${n}: too large or not decompressible; not read`)
  const { publisher, name, version } = manifest
  if (typeof publisher !== 'string' || typeof name !== 'string' || typeof version !== 'string') throw new Error('not an extension: extension/package.json without publisher, name or version')
  return { publisher, name, version, manifest, shipped: shipped.sort((a, b) => (a.path < b.path ? -1 : 1)), files }
}
