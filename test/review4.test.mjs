import { test } from 'node:test'
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { auditVsix, readVsix, shippedPackages } from '../dist/index.js'
import { appendToZip, EMPTY_ZIP } from '../dist/zip.js'

const manifest = (tp, pre) => `<?xml version="1.0"?><PackageManifest><Metadata><Identity Language="en-US" Id="e" Version="1.60.2026123008" Publisher="p"${tp ? ` TargetPlatform="${tp}"` : ''} /><Properties>${pre ? '<Property Id="Microsoft.VisualStudio.Code.PreRelease" Value="true" />' : ''}</Properties></Metadata></PackageManifest>`

test('.vsix: target platform and pre-release from extension.vsixmanifest', () => {
  const v = (tp, pre) => readVsix(appendToZip(EMPTY_ZIP, [
    { name: 'extension.vsixmanifest', data: Buffer.from(manifest(tp, pre)) },
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'p', name: 'e', version: '1.60.2026123008' })) }
  ]))
  const a = v('win32-x64', true)
  assert.deepEqual([a.targetPlatform, a.preRelease], ['win32-x64', true])
  const b = v('universal', false)
  assert.deepEqual([b.targetPlatform, b.preRelease], [undefined, undefined])
})

test('remedy: a finding not found while some newer files were not read is undetermined, not gone', async () => {
  const vsixOf = (version, shipped, big) => appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'pub', name: 'ext', version })) },
    ...shipped.map(([n, v]) => ({ name: `extension/node_modules/${n}/package.json`, data: Buffer.from(JSON.stringify({ name: n, version: v })) })),
    ...(big ? [{ name: 'extension/node_modules/big/package.json', data: Buffer.alloc(5 * 1024 * 1024, 32) }] : [])
  ])
  const base = 'https://open-vsx.org/api/pub/ext'
  const fetch = async (url, init) => {
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: q.package.name === 'lodash' ? [{ id: 'GHSA-l' }] : [] })) }) }
    if (url === `${base}/versions?size=50`) return { status: 200, text: async () => JSON.stringify({ versions: { '2.0.0': '', '1.0.0': '' } }) }
    if (url === `${base}/2.0.0`) return { status: 200, text: async () => JSON.stringify({ version: '2.0.0', files: { download: `${base}/2.0.0/file/x.vsix` } }) }
    return { status: 404, text: async () => '' }
  }
  // The newer version: other's package.json marked as deflated but not decompressible (method field patched to 8).
  const newer = Buffer.from(vsixOf('2.0.0', [['other', '1.0.0']], false))
  for (let at = newer.indexOf('PK\x03\x04'); at >= 0; at = newer.indexOf('PK\x03\x04', at + 4)) if (newer.toString('utf8', at + 30, at + 30 + newer.readUInt16LE(at + 26)).includes('other')) newer.writeUInt16LE(8, at + 8)
  for (let at = newer.indexOf('PK\x01\x02'); at >= 0; at = newer.indexOf('PK\x01\x02', at + 4)) if (newer.toString('utf8', at + 46, at + 46 + newer.readUInt16LE(at + 28)).includes('other')) newer.writeUInt16LE(8, at + 10)
  const r = await auditVsix([{ path: 'a.vsix', bytes: vsixOf('1.0.0', [['lodash', '4.17.15']]) }], { fetch, detection: null, bytes: async () => newer })
  assert.deepEqual([r.extensions[0].remedy.notShipped, r.extensions[0].remedy.undetermined], [[], ['lodash@4.17.15']])
  // Everything read: gone.
  const r2 = await auditVsix([{ path: 'a.vsix', bytes: vsixOf('1.0.0', [['lodash', '4.17.15']]) }], { fetch, detection: null, bytes: async () => vsixOf('2.0.0', [['other', '1.0.0']], false) })
  assert.deepEqual(r2.extensions[0].remedy.notShipped, ['lodash@4.17.15'])
})

test('an unreadable package.json in node_modules is a warning, not a crash', { skip: process.platform === 'win32' || process.getuid?.() === 0 }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'eea-r4-'))
  for (const n of ['a', 'b']) { mkdirSync(join(dir, 'node_modules', n), { recursive: true }); writeFileSync(join(dir, 'node_modules', n, 'package.json'), JSON.stringify({ name: n, version: '1.0.0' })) }
  chmodSync(join(dir, 'node_modules', 'a', 'package.json'), 0o000)
  const warnings = []
  assert.deepEqual(shippedPackages(dir, warnings).map((p) => p.name), ['b'])
  assert.equal(warnings.length, 1)
})

test('CLI: --help, --version, unknown options and stray arguments', async () => {
  const { spawnSync } = await import('node:child_process')
  const { fileURLToPath } = await import('node:url')
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url))
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' })
  assert.match(run('--help').stdout, /^Usage: editor-extension-audit/)
  assert.match(run('--version').stdout, /^\d+\.\d+\.\d+/)
  for (const args of [['--nope'], ['lst'], ['--home'], ['list', 'extra']]) assert.equal(run(...args).status, 2, args.join(' '))
})
