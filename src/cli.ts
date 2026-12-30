#!/usr/bin/env node
// editor-extension-audit [list] [--home DIR] [--json]: the installed extensions and the npm packages they ship with OSV
// advisories (inlined packages follow). Exit status: 2 if OSV could not be read, 1 if an extension ships a package
// with advisories, else 0.
import { existsSync, readFileSync } from 'node:fs'
import { auditExtensions, extensionsIn, installedExtensions, openVsxRemedy, osvAdvisories, readVsix, shippedPackages, toCycloneDX } from './index.js'

async function main (argv: string[]): Promise<number> {
  const i = argv.indexOf('--home')
  const home = i >= 0 ? argv[i + 1] : undefined
  const d = argv.indexOf('--extensions-dir')
  const warnings: string[] = []
  // --extensions-dir: one folder (an editor's --extensions-dir); else every editor under home, and (without --home) the
  // folder VSCODE_EXTENSIONS or VSCODE_PORTABLE names, as VS Code reads them.
  if (d >= 0 && (argv[d + 1] === undefined || !existsSync(argv[d + 1] as string))) { console.error(`editor-extension-audit: no folder ${argv[d + 1] ?? ''}`); return 2 }
  if (home !== undefined && !existsSync(home)) { console.error(`editor-extension-audit: no folder ${home}`); return 2 }
  const found = d >= 0 ? extensionsIn(argv[d + 1] as string, 'custom', warnings) : installedExtensions(home, warnings, home === undefined ? process.env : {})
  if (argv[0] === 'vsix') {
    // Extension packages (.vsix files): the npm packages each ships, with advisories, and the newest Open VSX version.
    let status = 0
    const results: unknown[] = []
    for (const file of argv.slice(1).filter((a) => !a.startsWith('--'))) {
      let v
      const vw: string[] = []
      try { v = readVsix(new Uint8Array(readFileSync(file)), vw) } catch (e) { console.error(`${file}: ${e instanceof Error ? e.message : String(e)}`); status = 2; continue }
      for (const w of vw) console.error(`warning: ${file}: ${w}`)
      const errors: string[] = []
      const adv = await osvAdvisories(v.shipped.map((p) => ({ name: p.name, version: p.version })), globalThis.fetch as never, errors)
      if (errors.length > 0) { for (const e of errors) console.error(`warning: ${e}`); status = 2 }
      const findings = v.shipped.flatMap((p) => { const ids = adv.get(`${p.name}@${p.version}`) ?? []; return ids.length > 0 ? [{ package: p.name, version: p.version, path: p.path, advisories: ids }] : [] })
      const notes: string[] = []
      const ext = { id: `${v.publisher}.${v.name}`.toLowerCase(), publisher: v.publisher, name: v.name, version: v.version, path: file, editor: 'vsix' }
      let remedy: Awaited<ReturnType<typeof openVsxRemedy>> | null | undefined
      if (findings.length > 0 && !argv.includes('--no-remedy')) {
        // Open VSX or its newer .vsix can fail (or be malformed): a note, and the other files still get audited.
        try { remedy = await openVsxRemedy(ext, findings, globalThis.fetch as never, notes) } catch (e) { notes.push(`${ext.id}: ${e instanceof Error ? e.message : String(e)}`); remedy = null }
      }
      results.push({ file, extension: ext, shipped: v.shipped.length, findings, ...(remedy !== undefined ? { remedy } : {}), notes })
      if (!argv.includes('--json')) {
        console.log(`${file}: ${ext.id}@${v.version}, ${v.shipped.length} shipped packages, ${findings.length} with advisories`)
        for (const f of findings) console.log(`  ${f.package}@${f.version} (${f.path}): ${f.advisories.join(', ')}`)
        if (remedy) console.log(remedy.newer === null ? '  -> no newer stable version on Open VSX' : `  -> ${remedy.newer} on Open VSX: fixed ${remedy.fixed.length}, no longer shipped ${remedy.notShipped.length}, still affected ${remedy.stillAffected.length}`)
        for (const n of notes) console.error(`note: ${n}`)
      }
      if (findings.length > 0 && status === 0) status = 1
    }
    if (argv.includes('--json')) console.log(JSON.stringify(results, null, 1))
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
  if (result.notes.length > 0) console.error(`editor-extension-audit: ${result.notes.length} note${result.notes.length === 1 ? '' : 's'} (remedies that could not be determined; see "notes" in --json)`)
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
        const m = r.remedy
        console.log(m.newer === null
          ? `  -> no newer ${r.extension.preRelease === true ? '' : 'stable '}version on Open VSX`
          : `  -> ${m.newer} on Open VSX${m.verified ? '' : ' (unverified namespace)'}: fixed ${m.fixed.length}, no longer shipped ${m.notShipped.length}, still affected ${m.stillAffected.length}${m.stillAffected.length > 0 ? ` (${m.stillAffected.join(', ')})` : ''}`)
      }
    }
    console.log(`${found.length} extensions; ${result.extensions.filter((r) => r.findings.length > 0).length} ship npm packages with advisories.`)
  }
  if (result.incomplete) return 2
  return result.extensions.some((r) => r.findings.length > 0) ? 1 : 0
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { console.error(`editor-extension-audit: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
