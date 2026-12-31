#!/usr/bin/env node
// editor-extension-audit: the npm packages inside installed editor extensions (or .vsix files), shipped and inlined,
// with OSV advisories and Open VSX remedies (see HELP).
import { existsSync, readFileSync } from 'node:fs'
import { openVsxLatest, recommendations } from './recommended.js'
import { timedFetch } from './osv.js'
import { auditExtensions, auditVsix, readVsix, refuted, type Extension, type ExtensionResult, type ShippedPackage, extensionsIn, installedExtensions, shippedPackages, toCycloneDX } from './index.js'

// Text output: control characters from extension files (names, versions, paths) are shown as "?", so a package.json
// cannot move the cursor, erase lines or send terminal sequences (tabs kept: the list's columns). JSON output escapes them.
const clean = (s: string): string => s.replace(/[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/g, '?')
const say = (s: string): void => { console.log(clean(s)) }
const warn = (s: string): void => { console.error(clean(s)) }

// Findings that count (a finding whose version the code contradicts, with an unaffected closer release, is listed only).
const affected = (r: ExtensionResult): boolean => r.findings.some((f) => !refuted(f)) || (r.possible ?? []).length > 0

const HELP = `Usage: editor-extension-audit [list | vsix FILE.vsix...] [options]

Audits the npm packages inside editor extensions (VS Code, Cursor, Windsurf,
VSCodium, Positron, their remote servers): shipped in node_modules and inlined
into bundles, with OSV advisories and the newest version on Open VSX.

Commands:
  (none)             audit the installed extensions
  list               list the installed extensions
  vsix FILE...       audit .vsix files (read without unpacking)
  recommended [DIR]  audit the extensions DIR/.vscode/extensions.json and
                     DIR/*.code-workspace recommend (newest stable version
                     from Open VSX); DIR may be a .code-workspace file

Options:
  --home DIR         look for editor folders under DIR instead of your home
  --extensions-dir DIR
                     audit one extensions folder only
  --json             JSON output
  --cyclonedx        CycloneDX 1.6 SBOM output
  --no-remedy        do not look up newer versions on Open VSX
  --no-version-check do not check versions from repository lockfiles against
                     the bundle's code (fingerprints; downloads tarballs)
  --deep             also look for versions of inlined packages named without
                     any, by fingerprints (slow: downloads many tarballs)
  --version          print the version
  --help             print this help

Exit status: 0 nothing found, 1 findings, 2 incomplete or wrong usage.
Inlined packages need @rootweave/inlined-dependency-audit next to this package.`

const FLAGS = new Set(['--json', '--cyclonedx', '--no-remedy', '--no-version-check', '--deep'])
const WITH_VALUE = new Set(['--home', '--extensions-dir'])

async function main (argv: string[]): Promise<number> {
  // Options anywhere; "--" ends them (a file or folder named "-x"); the first other argument is the command.
  const flags = new Set<string>()
  const values = new Map<string, string>()
  const positionals: string[] = []
  for (let k = 0; k < argv.length; k++) {
    const a = argv[k] as string
    if (a === '--') { positionals.push(...argv.slice(k + 1)); break }
    if (a === '--help' || a === '-h') { console.log(HELP); return 0 }
    if (a === '--version') {
      try { console.log(String((JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: unknown }).version)) } catch { console.log('unknown') }
      return 0
    }
    if (WITH_VALUE.has(a)) { const v = argv[k + 1]; if (v === undefined || v.startsWith('--')) { warn(`editor-extension-audit: ${a} needs a value`); return 2 } values.set(a, v); k++; continue }
    if (a.startsWith('-')) { if (!FLAGS.has(a)) { warn(`editor-extension-audit: unknown option ${a} (see --help)`); return 2 } flags.add(a); continue }
    positionals.push(a)
  }
  // Unknown commands and stray arguments are usage errors (a typo must not run a different audit).
  const command = positionals[0] === 'list' || positionals[0] === 'vsix' || positionals[0] === 'recommended' ? positionals[0] : 'audit'
  const args = command === 'audit' ? positionals : positionals.slice(1)
  if ((command === 'audit' || command === 'list') && args.length > 0) { warn(`editor-extension-audit: unexpected argument ${args[0] as string} (see --help)`); return 2 }
  if (command === 'recommended' && args.length > 1) { warn(`editor-extension-audit: unexpected argument ${args[1] as string} (see --help)`); return 2 }
  if (command === 'vsix' && args.length === 0) { warn('editor-extension-audit: vsix needs one or more .vsix files (see --help)'); return 2 }
  const home = values.get('--home')
  const extensionsDir = values.get('--extensions-dir')
  const warnings: string[] = []
  let found: Extension[] = []
  if (command === 'audit' || command === 'list') {
    // --extensions-dir: one folder (an editor's --extensions-dir); else every editor under home, and (without --home)
    // the folder VSCODE_EXTENSIONS or VSCODE_PORTABLE names, as VS Code reads them.
    if (extensionsDir !== undefined && !existsSync(extensionsDir)) { warn(`editor-extension-audit: no folder ${extensionsDir}`); return 2 }
    if (home !== undefined && !existsSync(home)) { warn(`editor-extension-audit: no folder ${home}`); return 2 }
    found = extensionsDir !== undefined ? extensionsIn(extensionsDir, 'custom', warnings) : installedExtensions(home, warnings, home === undefined ? process.env : {})
  }
  if (command === 'list') {
    for (const w of warnings) warn(`warning: ${w}`)
    if (flags.has('--json')) console.log(JSON.stringify(found, null, 1))
    else for (const e of found) say(`${e.editor}\t${e.id}@${e.version}\t${e.path}`)
    return 0
  }
  const options = { remedy: !flags.has('--no-remedy'), versionCheck: !flags.has('--no-version-check'), deep: flags.has('--deep') }
  let result
  let unreadable = false
  const shippedByPath = new Map<string, ShippedPackage[]>()
  if (command === 'recommended') {
    // The extensions a project recommends (.vscode/extensions.json), newest stable version from Open VSX.
    const dir = args[0] ?? '.'
    let ids: string[] | null
    try { ids = recommendations(dir, warnings) } catch (e) { warn(`editor-extension-audit: ${e instanceof Error ? e.message : String(e)}`); return 2 }
    if (ids === null) { warn(`editor-extension-audit: no .vscode/extensions.json or .code-workspace file in ${dir}`); return 2 }
    const files: Array<{ path: string, bytes: Uint8Array }> = []
    const notes: string[] = []
    const errors: string[] = []
    for (const id of ids) {
      const latest = await openVsxLatest(id, timedFetch, notes, errors)
      // Labelled by its Open VSX page.
      if (latest !== null) files.push({ path: `https://open-vsx.org/extension/${id.replace('.', '/')}/${latest.version}`, bytes: latest.bytes })
    }
    for (const n of notes) warn(`warning: ${n}`)
    for (const e of errors) warn(`warning: ${e}`)
    if (errors.length > 0) unreadable = true
    result = await auditVsix(files, { ...options, remedy: false })
    if (flags.has('--cyclonedx')) for (const f of files) { try { shippedByPath.set(f.path, readVsix(f.bytes).shipped) } catch {} }
  } else if (command === 'vsix') {
    // Extension packages (.vsix files), read without unpacking them.
    const files: Array<{ path: string, bytes: Uint8Array }> = []
    for (const file of args) {
      try { files.push({ path: file, bytes: new Uint8Array(readFileSync(file)) }) } catch (e) { warn(`${file}: ${e instanceof Error ? e.message : String(e)}`); unreadable = true }
    }
    result = await auditVsix(files, options)
    // For CycloneDX: every shipped package of each file (the audit keeps counts only).
    if (flags.has('--cyclonedx')) for (const f of files) { try { shippedByPath.set(f.path, readVsix(f.bytes).shipped) } catch {} }
  } else {
    result = await auditExtensions(found, options)
    if (flags.has('--cyclonedx')) for (const e of found) shippedByPath.set(e.path, shippedPackages(e.path))
  }
  for (const w of [...warnings, ...result.warnings]) warn(`warning: ${w}`)
  if (result.notes.length > 0) warn(`editor-extension-audit: ${result.notes.length} note${result.notes.length === 1 ? '' : 's'} (versions or remedies that could not be determined; see "notes" in --json)`)
  if (!result.inlinedDetection && !flags.has('--json') && !flags.has('--cyclonedx')) warn('editor-extension-audit: packages inlined into extensions\' own files are not looked for: install @rootweave/inlined-dependency-audit next to this package for that')
  if (flags.has('--cyclonedx')) {
    let version = '0.0.0'
    try { version = String((JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: unknown }).version ?? version) } catch {}
    console.log(JSON.stringify(toCycloneDX(result, shippedByPath, version), null, 1))
  } else if (flags.has('--json')) console.log(JSON.stringify(result, null, 1))
  else {
    for (const r of result.extensions) {
      if (r.findings.length === 0 && (r.possible ?? []).length === 0) continue
      say(`${r.extension.editor === 'vsix' ? r.extension.path : r.extension.editor}: ${r.extension.id}@${r.extension.version}`)
      for (const f of r.findings) {
        const vc = f.versionCheck
        const check = vc === undefined
          ? ''
          : vc.closest === f.version && vc.lockfileVersion !== f.version
            ? ` ${vc.lockfileVersion}, but its code matches ${f.version}`
            : vc.result === 'confirmed'
              ? ', confirmed by its code'
              : vc.result === 'closer'
                ? `; its code matches ${vc.closest ?? ''} better (${vc.closestAdvisories === null || vc.closestAdvisories === undefined ? 'advisories not known' : vc.closestAdvisories.length === 0 ? 'no advisories' : `advisories: ${vc.closestAdvisories.join(', ')}`})`
                : ', not confirmed by its code'
        const vs = f.versionSearch
        const searched = vs === undefined ? '' : `; version found by its code among ${vs.compared} releases${(vs.close ?? []).length > 1 ? ` (about as close: ${(vs.close ?? []).filter((v) => v !== f.version).join(', ')})` : ''}`
        say(`  ${f.package}@${f.version} (${f.how === 'inlined' ? `inlined in ${f.path}${f.recognizedBy?.includes('upstream-lockfile') === true ? `; ${vc !== undefined && vc.closest === f.version && vc.lockfileVersion !== f.version ? 'the repository lockfile pins' : 'version from the repository lockfile'}${check}` : ''}${searched}` : f.path}): ${f.advisories.join(', ')}`)
      }
      for (const f of r.possible ?? []) say(`  ${f.package}@${f.candidates.join(' or ')} (inlined in ${f.path}; every candidate affected): ${f.advisories.join(', ')}`)
      if (r.remedy) {
        const m = r.remedy
        say(m.newer === null
          ? `  -> no newer ${r.extension.preRelease === true ? '' : 'stable '}version on Open VSX`
          : `  -> ${m.newer} on Open VSX${m.verified ? '' : ' (unverified namespace)'}: fixed ${m.fixed.length}, no longer shipped ${m.notShipped.length}, still affected ${m.stillAffected.length}${m.stillAffected.length > 0 ? ` (${m.stillAffected.join(', ')})` : ''}${m.otherAdvisories.length > 0 ? `, other advisories ${m.otherAdvisories.length} (${m.otherAdvisories.join(', ')})` : ''}${m.undetermined.length > 0 ? `, cannot tell ${m.undetermined.length} (${m.undetermined.join(', ')})` : ''}`)
      }
    }
    say(`${result.extensions.length} ${command === 'vsix' ? '.vsix files' : command === 'recommended' ? 'recommended extensions (from Open VSX)' : 'extensions'}; ${result.extensions.filter(affected).length} ship or inline npm packages with advisories.`)
    const unknown = result.extensions.map((r) => (r.inlined ?? []).filter((i) => i.version === null && i.candidates === undefined).length)
    const unknownTotal = unknown.reduce((a, b) => a + b, 0)
    if (unknownTotal > 0) say(`${unknownTotal} inlined package${unknownTotal === 1 ? '' : 's'} in ${unknown.filter((n) => n > 0).length} extension${unknown.filter((n) => n > 0).length === 1 ? '' : 's'} could not be checked: no version in the files, and none from the extension repository's lockfile (see "inlined" in --json).`)
  }
  if (result.incomplete || unreadable) return 2
  return result.extensions.some(affected) ? 1 : 0
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { warn(`editor-extension-audit: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
