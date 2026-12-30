#!/usr/bin/env node
// editor-extension-audit [list] [--home DIR] [--json]: the installed extensions and the npm packages they ship with OSV
// advisories (inlined packages follow). Exit status: 2 if OSV could not be read, 1 if an extension ships a package
// with advisories, else 0.
import { readFileSync } from 'node:fs'
import { auditExtensions, installedExtensions, osvAdvisories, readVsix, shippedPackages, toCycloneDX } from './index.js'

async function main (argv: string[]): Promise<number> {
  const i = argv.indexOf('--home')
  const home = i >= 0 ? argv[i + 1] : undefined
  const warnings: string[] = []
  const found = installedExtensions(home, warnings)
  if (argv[0] === 'vsix') {
    // Extension packages (.vsix files): the npm packages each ships, with advisories.
    let status = 0
    for (const file of argv.slice(1).filter((a) => !a.startsWith('--'))) {
      let v
      try { v = readVsix(new Uint8Array(readFileSync(file))) } catch (e) { console.error(`${file}: ${e instanceof Error ? e.message : String(e)}`); status = 2; continue }
      const errors: string[] = []
      const adv = await osvAdvisories(v.shipped.map((p) => ({ name: p.name, version: p.version })), globalThis.fetch as never, errors)
      if (errors.length > 0) { for (const e of errors) console.error(`warning: ${e}`); status = 2 }
      const hits = v.shipped.filter((p) => (adv.get(`${p.name}@${p.version}`) ?? []).length > 0)
      console.log(`${file}: ${v.publisher}.${v.name}@${v.version}, ${v.shipped.length} shipped packages, ${hits.length} with advisories`)
      for (const p of hits) console.log(`  ${p.name}@${p.version} (${p.path}): ${(adv.get(`${p.name}@${p.version}`) ?? []).join(', ')}`)
      if (hits.length > 0 && status === 0) status = 1
    }
    return status
  }
  if (argv[0] === 'list') {
    for (const w of warnings) console.error(`warning: ${w}`)
    if (argv.includes('--json')) console.log(JSON.stringify(found, null, 1))
    else for (const e of found) console.log(`${e.editor}\t${e.id}@${e.version}\t${e.path}`)
    return 0
  }
  const result = await auditExtensions(found, { remedy: !argv.includes('--no-remedy') })
  for (const w of [...warnings, ...result.warnings]) console.error(`warning: ${w}`)
  if (argv.includes('--cyclonedx')) {
    let version = '0.0.0'
    try { version = String((JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: unknown }).version ?? version) } catch {}
    console.log(JSON.stringify(toCycloneDX(result, new Map(found.map((e) => [e.path, shippedPackages(e.path)])), version), null, 1))
  } else if (argv.includes('--json')) console.log(JSON.stringify(result, null, 1))
  else {
    for (const r of result.extensions) {
      if (r.findings.length === 0) continue
      console.log(`${r.extension.editor}: ${r.extension.id}@${r.extension.version}`)
      for (const f of r.findings) console.log(`  ${f.package}@${f.version} (${f.path}): ${f.advisories.join(', ')}`)
      if (r.remedy) {
        const fixed = r.findings.length - r.remedy.stillAffected.length
        console.log(r.remedy.latest === r.extension.version
          ? `  -> ${r.extension.version} is the newest version on Open VSX; no fix released`
          : `  -> newest on Open VSX: ${r.remedy.latest} (${fixed} of ${r.findings.length} fixed there; still affected: ${r.remedy.stillAffected.join(', ') || 'none'})`)
      }
    }
    console.log(`${found.length} extensions; ${result.extensions.filter((r) => r.findings.length > 0).length} ship npm packages with advisories.`)
  }
  if (result.incomplete) return 2
  return result.extensions.some((r) => r.findings.length > 0) ? 1 : 0
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { console.error(`editor-extension-audit: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
