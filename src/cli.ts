#!/usr/bin/env node
// editor-extension-audit [list] [--home DIR] [--json]: the installed extensions and the npm packages they ship with OSV
// advisories (inlined packages follow). Exit status: 2 if OSV could not be read, 1 if an extension ships a package
// with advisories, else 0.
import { existsSync, readFileSync } from 'node:fs'
import { auditExtensions, extensionsIn, installedExtensions, openVsxRemedy, osvAdvisories, readVsix, shippedPackages, toCycloneDX } from './index.js'

// Text output: control characters from extension files (names, versions, paths) are shown as "?", so a package.json
// cannot move the cursor, erase lines or send terminal sequences (tabs kept: the list's columns). JSON output escapes them.
const clean = (s: string): string => s.replace(/[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/g, '?')
const say = (s: string): void => { console.log(clean(s)) }
const warn = (s: string): void => { console.error(clean(s)) }

async function main (argv: string[]): Promise<number> {
  const i = argv.indexOf('--home')
  const home = i >= 0 ? argv[i + 1] : undefined
  const d = argv.indexOf('--extensions-dir')
  const warnings: string[] = []
  // --extensions-dir: one folder (an editor's --extensions-dir); else every editor under home, and (without --home) the
  // folder VSCODE_EXTENSIONS or VSCODE_PORTABLE names, as VS Code reads them.
  if (d >= 0 && (argv[d + 1] === undefined || !existsSync(argv[d + 1] as string))) { warn(`editor-extension-audit: no folder ${argv[d + 1] ?? ''}`); return 2 }
  if (home !== undefined && !existsSync(home)) { warn(`editor-extension-audit: no folder ${home}`); return 2 }
  const found = d >= 0 ? extensionsIn(argv[d + 1] as string, 'custom', warnings) : installedExtensions(home, warnings, home === undefined ? process.env : {})
  if (argv[0] === 'vsix') {
    // Extension packages (.vsix files): the npm packages each ships, with advisories, and the newest Open VSX version.
    let status = 0
    const results: unknown[] = []
    for (const file of argv.slice(1).filter((a) => !a.startsWith('--'))) {
      let v
      const vw: string[] = []
      try { v = readVsix(new Uint8Array(readFileSync(file)), vw) } catch (e) { warn(`${file}: ${e instanceof Error ? e.message : String(e)}`); status = 2; continue }
      for (const w of vw) warn(`warning: ${file}: ${w}`)
      const errors: string[] = []
      const adv = await osvAdvisories(v.shipped.map((p) => ({ name: p.name, version: p.version })), globalThis.fetch as never, errors)
      if (errors.length > 0) { for (const e of errors) warn(`warning: ${e}`); status = 2 }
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
        say(`${file}: ${ext.id}@${v.version}, ${v.shipped.length} shipped packages, ${findings.length} with advisories`)
        for (const f of findings) say(`  ${f.package}@${f.version} (${f.path}): ${f.advisories.join(', ')}`)
        if (remedy) say(remedy.newer === null ? '  -> no newer stable version on Open VSX' : `  -> ${remedy.newer} on Open VSX: fixed ${remedy.fixed.length}, no longer shipped ${remedy.notShipped.length}, still affected ${remedy.stillAffected.length}${remedy.otherAdvisories.length > 0 ? `, other advisories ${remedy.otherAdvisories.length}` : ''}`)
        for (const n of notes) warn(`note: ${n}`)
      }
      if (findings.length > 0 && status === 0) status = 1
    }
    if (argv.includes('--json')) console.log(JSON.stringify(results, null, 1))
    return status
  }
  if (argv[0] === 'list') {
    for (const w of warnings) warn(`warning: ${w}`)
    if (argv.includes('--json')) console.log(JSON.stringify(found, null, 1))
    else for (const e of found) say(`${e.editor}\t${e.id}@${e.version}\t${e.path}`)
    return 0
  }
  const result = await auditExtensions(found, { remedy: !argv.includes('--no-remedy') })
  for (const w of [...warnings, ...result.warnings]) warn(`warning: ${w}`)
  if (result.notes.length > 0) warn(`editor-extension-audit: ${result.notes.length} note${result.notes.length === 1 ? '' : 's'} (versions or remedies that could not be determined; see "notes" in --json)`)
  if (!result.inlinedDetection && !argv.includes('--json') && !argv.includes('--cyclonedx')) warn('editor-extension-audit: packages inlined into extensions\' own files are not looked for: install @rootweave/inlined-dependency-audit next to this package for that')
  if (argv.includes('--cyclonedx')) {
    let version = '0.0.0'
    try { version = String((JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: unknown }).version ?? version) } catch {}
    console.log(JSON.stringify(toCycloneDX(result, new Map(found.map((e) => [e.path, shippedPackages(e.path)])), version), null, 1))
  } else if (argv.includes('--json')) console.log(JSON.stringify(result, null, 1))
  else {
    for (const r of result.extensions) {
      if (r.findings.length === 0 && (r.possible ?? []).length === 0) continue
      say(`${r.extension.editor}: ${r.extension.id}@${r.extension.version}`)
      for (const f of r.findings) say(`  ${f.package}@${f.version} (${f.how === 'inlined' ? `inlined in ${f.path}` : f.path}): ${f.advisories.join(', ')}`)
      for (const f of r.possible ?? []) say(`  ${f.package}@${f.candidates.join(' or ')} (inlined in ${f.path}; every candidate affected): ${f.advisories.join(', ')}`)
      if (r.remedy) {
        const m = r.remedy
        say(m.newer === null
          ? `  -> no newer ${r.extension.preRelease === true ? '' : 'stable '}version on Open VSX`
          : `  -> ${m.newer} on Open VSX${m.verified ? '' : ' (unverified namespace)'}: fixed ${m.fixed.length}, no longer shipped ${m.notShipped.length}, still affected ${m.stillAffected.length}${m.stillAffected.length > 0 ? ` (${m.stillAffected.join(', ')})` : ''}${m.otherAdvisories.length > 0 ? `, other advisories ${m.otherAdvisories.length} (${m.otherAdvisories.join(', ')})` : ''}`)
      }
    }
    say(`${found.length} extensions; ${result.extensions.filter((r) => r.findings.length > 0 || (r.possible ?? []).length > 0).length} ship or inline npm packages with advisories.`)
    const unknown = result.extensions.map((r) => (r.inlined ?? []).filter((i) => i.version === null && i.candidates === undefined).length)
    const unknownTotal = unknown.reduce((a, b) => a + b, 0)
    if (unknownTotal > 0) say(`${unknownTotal} inlined package${unknownTotal === 1 ? '' : 's'} in ${unknown.filter((n) => n > 0).length} extension${unknown.filter((n) => n > 0).length === 1 ? '' : 's'} could not be checked: no version in the files, and none from the extension repository's lockfile (see "inlined" in --json).`)
  }
  if (result.incomplete) return 2
  return result.extensions.some((r) => r.findings.length > 0 || (r.possible ?? []).length > 0) ? 1 : 0
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { warn(`editor-extension-audit: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
