// CycloneDX 1.6: one component per installed extension (type "application", the editor as a property), with the npm
// packages it ships nested inside (purls), and the advisories found as vulnerabilities - so SBOM consumers
// (Dependency-Track, osv-scanner, Grype) see the packages inside developer tools.
import { randomUUID } from 'node:crypto'
import { refuted, type AuditResult } from './audit.js'
import type { ShippedPackage } from './shipped.js'

const purl = (name: string, version: string): string => `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}@${encodeURIComponent(version)}`

export function toCycloneDX (result: AuditResult, shipped: Map<string, ShippedPackage[]>, toolVersion: string): object {
  const vulns = new Map<string, Set<string>>()
  const used = new Set<string>()
  const unique = (ref: string): string => { let r = ref; for (let n = 2; used.has(r); n++) r = `${ref}:${n}`; used.add(r); return r }
  const components = result.extensions.map((r) => {
    const e = r.extension
    const host = unique(`ext:${e.editor}:${e.id}@${e.version}`)
    const refs = new Map<string, string[]>()
    const nested = (shipped.get(e.path) ?? []).map((p) => {
      const ref = unique(`${host}#${p.path}`)
      refs.set(`${p.name}@${p.version}`, [...(refs.get(`${p.name}@${p.version}`) ?? []), ref])
      return { type: 'library', 'bom-ref': ref, name: p.name, version: p.version, purl: purl(p.name, p.version), properties: [{ name: 'eea:path', value: p.path }] }
    })
    // Inlined packages with an exact version: nested too, with the file holding them.
    const inlinedRefs = new Map<string, string[]>()
    for (const i of r.inlined ?? []) {
      if (i.version === null) continue
      const ref = unique(`${host}#inlined:${i.name}@${i.version}`)
      inlinedRefs.set(`${i.name}@${i.version}`, [...(inlinedRefs.get(`${i.name}@${i.version}`) ?? []), ref])
      nested.push({ type: 'library', 'bom-ref': ref, name: i.name, version: i.version, purl: purl(i.name, i.version), properties: [{ name: 'eea:inlined-in', value: i.files.join(', ') }, { name: 'eea:recognized-by', value: i.how.join(', ') }] })
    }
    // Inlined packages with several candidate versions: a component without a version, the candidates as a property;
    // advisories all candidates have (possible findings) are linked to it.
    const candidateRefs = new Map<string, string>()
    for (const i of r.inlined ?? []) {
      if (i.version !== null || i.candidates === undefined) continue
      const ref = unique(`${host}#inlined:${i.name}`)
      candidateRefs.set(i.name, ref)
      nested.push({ type: 'library', 'bom-ref': ref, name: i.name, purl: `pkg:npm/${i.name.startsWith('@') ? `%40${i.name.slice(1)}` : i.name}`, properties: [{ name: 'eea:inlined-in', value: i.files.join(', ') }, { name: 'eea:candidate-versions', value: i.candidates.join(', ') }] } as typeof nested[number])
    }
    for (const f of r.possible ?? []) {
      const ref = candidateRefs.get(f.package)
      if (ref !== undefined) for (const id of f.advisories) { const s = vulns.get(id) ?? new Set<string>(); s.add(ref); vulns.set(id, s) }
    }
    for (const f of r.findings) {
      // A finding whose version the bundle's code refutes is not a vulnerability of this BOM.
      if (refuted(f)) continue
      // Every copy of that version (one name@version can be shipped at several paths).
      for (const ref of (f.how === 'inlined' ? inlinedRefs : refs).get(`${f.package}@${f.version}`) ?? []) {
        for (const id of f.advisories) { const s = vulns.get(id) ?? new Set<string>(); s.add(ref); vulns.set(id, s) }
      }
    }
    return {
      type: 'application',
      'bom-ref': host,
      group: e.publisher,
      name: e.name,
      version: e.version,
      properties: [{ name: 'eea:editor', value: e.editor }, { name: 'eea:id', value: e.id }],
      ...(nested.length > 0 ? { components: nested } : {})
    }
  })
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'editor-extension-audit', version: toolVersion }] },
      component: { type: 'device', 'bom-ref': 'machine', name: 'installed editor extensions' }
    },
    components,
    ...(vulns.size > 0 ? { vulnerabilities: [...vulns].map(([id, refs]) => ({ id, source: { name: 'OSV', url: `https://osv.dev/vulnerability/${id}` }, affects: [...refs].map((ref) => ({ ref })) })) } : {})
  }
}
