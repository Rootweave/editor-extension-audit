// The npm packages an extension ships in its own node_modules (nested and scoped folders included), by their
// package.json name and version. Symbolic links are not followed (an extension folder is untrusted input).
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

export interface ShippedPackage { name: string, version: string, path: string }

export function shippedPackages (extensionPath: string, warnings: string[] = [], limit = 20000): ShippedPackage[] {
  const out: ShippedPackage[] = []
  const visit = (nm: string, depth: number): void => {
    if (depth > 30 || out.length >= limit) return
    let entries: string[]
    try { entries = readdirSync(nm) } catch { return }
    for (const e of entries.sort()) {
      if (e.startsWith('.')) continue
      const dirs = e.startsWith('@') ? (() => { try { return readdirSync(join(nm, e)).map((x) => join(nm, e, x)) } catch { return [] } })() : [join(nm, e)]
      for (const d of dirs) {
        try { if (!lstatSync(d).isDirectory()) continue } catch { continue }
        try {
          const m = JSON.parse(readFileSync(join(d, 'package.json'), 'utf8')) as { name?: unknown, version?: unknown }
          if (typeof m === 'object' && m !== null && typeof m.name === 'string' && typeof m.version === 'string') out.push({ name: m.name, version: m.version, path: relative(extensionPath, d).split(sep).join('/') })
        } catch { warnings.push(`${d}: no readable package.json`) }
        visit(join(d, 'node_modules'), depth + 1)
      }
    }
  }
  visit(join(extensionPath, 'node_modules'), 0)
  if (out.length >= limit) warnings.push(`${extensionPath}: more than ${limit} packages; the rest not read`)
  return out
}
