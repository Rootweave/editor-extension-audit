// Per extension: the npm packages it ships (node_modules) with their OSV advisories. Inlined packages (bundled into the
// extension's own files) follow, from inlined-dependency-audit's detection.
import type { Extension } from './discover.js'
import { osvAdvisories, type Fetcher } from './osv.js'
import { openVsxRemedy, type BytesFetcher, type Remedy } from './remedy.js'
import { shippedPackages, type ShippedPackage } from './shipped.js'

export interface ExtensionFinding { package: string, version: string, how: 'shipped', path: string, advisories: string[] }
export interface ExtensionResult { extension: Extension, shipped: number, findings: ExtensionFinding[], remedy?: Remedy | null }
export interface AuditResult { extensions: ExtensionResult[], warnings: string[], notes: string[], incomplete: boolean }

export async function auditExtensions (extensions: Extension[], options: { fetch?: Fetcher, remedy?: boolean, bytes?: BytesFetcher } = {}): Promise<AuditResult> {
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
  // Remedies: the newest version on Open VSX, and which affected packages it still ships.
  const notes: string[] = []
  if (options.remedy !== false) {
    for (const r of results) {
      if (r.findings.length === 0) continue
      try { r.remedy = await openVsxRemedy(r.extension.publisher, r.extension.name, r.extension.version, r.findings.map((f) => ({ package: f.package, version: f.version, advisories: f.advisories })), fetcher, notes, options.bytes) } catch (e) { notes.push(`${r.extension.id}: ${e instanceof Error ? e.message : String(e)}`); r.remedy = null }
    }
  }
  return { extensions: results, warnings: [...warnings, ...errors], notes, incomplete: errors.length > 0 }
}
