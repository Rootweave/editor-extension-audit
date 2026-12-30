#!/usr/bin/env node
// editor-extension-audit [list] [--home DIR] [--json]: the installed extensions and the npm packages they ship with OSV
// advisories (inlined packages follow). Exit status: 2 if OSV could not be read, 1 if an extension ships a package
// with advisories, else 0.
import { auditExtensions, installedExtensions } from './index.js'

async function main (argv: string[]): Promise<number> {
  const i = argv.indexOf('--home')
  const home = i >= 0 ? argv[i + 1] : undefined
  const warnings: string[] = []
  const found = installedExtensions(home, warnings)
  if (argv[0] === 'list') {
    for (const w of warnings) console.error(`warning: ${w}`)
    if (argv.includes('--json')) console.log(JSON.stringify(found, null, 1))
    else for (const e of found) console.log(`${e.editor}\t${e.id}@${e.version}\t${e.path}`)
    return 0
  }
  const result = await auditExtensions(found)
  for (const w of [...warnings, ...result.warnings]) console.error(`warning: ${w}`)
  if (argv.includes('--json')) console.log(JSON.stringify(result, null, 1))
  else {
    for (const r of result.extensions) {
      if (r.findings.length === 0) continue
      console.log(`${r.extension.editor}: ${r.extension.id}@${r.extension.version}`)
      for (const f of r.findings) console.log(`  ${f.package}@${f.version} (${f.path}): ${f.advisories.join(', ')}`)
    }
    console.log(`${found.length} extensions; ${result.extensions.filter((r) => r.findings.length > 0).length} ship npm packages with advisories.`)
  }
  if (result.incomplete) return 2
  return result.extensions.some((r) => r.findings.length > 0) ? 1 : 0
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { console.error(`editor-extension-audit: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
