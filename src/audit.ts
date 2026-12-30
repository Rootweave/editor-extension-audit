// Per extension: the npm packages it ships (node_modules) with their OSV advisories. Inlined packages (bundled into the
// extension's own files) follow, from inlined-dependency-audit's detection.
import type { Extension } from './discover.js'
import { osvAdvisories, type Fetcher } from './osv.js'
import { shippedPackages, type ShippedPackage } from './shipped.js'

export interface ExtensionFinding { package: string, version: string, how: 'shipped', path: string, advisories: string[] }
export interface ExtensionResult { extension: Extension, shipped: number, findings: ExtensionFinding[] }
export interface AuditResult { extensions: ExtensionResult[], warnings: string[], incomplete: boolean }

export async function auditExtensions (extensions: Extension[], options: { fetch?: Fetcher } = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as Fetcher)
  const warnings: string[] = []
  const perExt = extensions.map((e) => ({ extension: e, shipped: shippedPackages(e.path, warnings) }))
  const errors: string[] = []
  const adv = await osvAdvisories(perExt.flatMap((x) => x.shipped.map((p) => ({ name: p.name, version: p.version }))), fetcher, errors)
  const results: ExtensionResult[] = perExt.map(({ extension, shipped }) => ({
    extension,
    shipped: shipped.length,
    findings: shipped.flatMap((p: ShippedPackage) => {
      const ids = adv.get(`${p.name}@${p.version}`)
      return ids !== null && ids !== undefined && ids.length > 0 ? [{ package: p.name, version: p.version, how: 'shipped' as const, path: p.path, advisories: ids }] : []
    })
  }))
  return { extensions: results, warnings: [...warnings, ...errors], incomplete: errors.length > 0 }
}
