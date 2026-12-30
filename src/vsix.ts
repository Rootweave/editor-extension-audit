// A .vsix file (a zip): the extension's manifest (extension/package.json) and the npm packages it ships
// (extension/node_modules/**/package.json), without unpacking it.
import { readZip } from './zip.js'
import type { ShippedPackage } from './shipped.js'

export interface VsixContents { publisher: string, name: string, version: string, shipped: ShippedPackage[], files: Map<string, string> }

/** Reads a .vsix; `files` holds the extension's own .js/.map files (for inlined-package detection), text. */
export function readVsix (bytes: Uint8Array, warnings: string[] = []): VsixContents {
  let manifest: { publisher?: unknown, name?: unknown, version?: unknown } = {}
  const shipped: ShippedPackage[] = []
  const files = new Map<string, string>()
  for (const { name, data } of readZip(bytes)) {
    if (!name.startsWith('extension/')) continue
    const rel = name.slice('extension/'.length)
    if (rel === 'package.json') { try { manifest = JSON.parse(Buffer.from(data).toString('utf8')) } catch { warnings.push('extension/package.json: not JSON') } continue }
    const nm = /^(.*node_modules\/((?:@[^/]+\/)?[^/]+))\/package\.json$/.exec(rel)
    // A package root: package.json directly in node_modules/<name> or node_modules/@scope/<name>.
    if (nm !== null) {
      try {
        const m = JSON.parse(Buffer.from(data).toString('utf8')) as { name?: unknown, version?: unknown }
        if (typeof m.name === 'string' && typeof m.version === 'string') shipped.push({ name: m.name, version: m.version, path: nm[1] as string })
      } catch { warnings.push(`${name}: not JSON`) }
      continue
    }
    if (!rel.includes('node_modules/') && /\.(c|m)?js(\.map)?$/.test(rel)) files.set(rel, Buffer.from(data).toString('utf8'))
  }
  const { publisher, name, version } = manifest
  if (typeof publisher !== 'string' || typeof name !== 'string' || typeof version !== 'string') throw new Error('not an extension: extension/package.json without publisher, name or version')
  return { publisher, name, version, shipped: shipped.sort((a, b) => (a.path < b.path ? -1 : 1)), files }
}
