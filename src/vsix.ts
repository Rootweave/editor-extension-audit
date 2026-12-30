// A .vsix file (a zip): the extension's manifest (extension/package.json) and the npm packages it ships
// (extension/node_modules/**/package.json), without unpacking it.
import { readZip } from './zip.js'
import { packageOf, packageRootOf, stripBom, type ShippedPackage } from './shipped.js'

export interface VsixContents { publisher: string, name: string, version: string, shipped: ShippedPackage[], files: Map<string, string> }

/**
 * Reads a .vsix: the manifest and the shipped package roots only (other entries are not decompressed), each entry at
 * most 16 MB, all at most 256 MB. `files` is kept for the extension's own .js files once inlined-package detection is
 * added (empty for now).
 */
export function readVsix (bytes: Uint8Array, warnings: string[] = []): VsixContents {
  let manifest: { publisher?: unknown, name?: unknown, version?: unknown } = {}
  const shipped: ShippedPackage[] = []
  const files = new Map<string, string>()
  const skipped: string[] = []
  const want = (name: string): boolean => name === 'extension/package.json' || (name.startsWith('extension/') && packageRootOf(name.slice('extension/'.length)) !== null)
  for (const { name, data } of readZip(bytes, { want, maxEntry: 16 * 1024 * 1024, maxTotal: 256 * 1024 * 1024, skipped })) {
    const rel = name.slice('extension/'.length)
    const text = Buffer.from(data).toString('utf8')
    if (rel === 'package.json') { try { manifest = JSON.parse(stripBom(text)) } catch { warnings.push('extension/package.json: not JSON') } continue }
    const root = packageRootOf(rel)
    if (root === null) continue
    const pkg = packageOf(text, root, warnings)
    if (pkg !== null) shipped.push(pkg)
  }
  for (const n of skipped) warnings.push(`${n}: too large or not decompressible; not read`)
  const { publisher, name, version } = manifest
  if (typeof publisher !== 'string' || typeof name !== 'string' || typeof version !== 'string') throw new Error('not an extension: extension/package.json without publisher, name or version')
  return { publisher, name, version, shipped: shipped.sort((a, b) => (a.path < b.path ? -1 : 1)), files }
}
