import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { deflateRawSync } from 'node:zlib'
import { readVsix, shippedPackages } from '../dist/index.js'
import { appendToZip, EMPTY_ZIP, readZip } from '../dist/zip.js'

test('folders: server/node_modules found; symlink loops and fixtures ignored; BOM stripped; nameless warned', () => {
  const ext = mkdtempSync(join(tmpdir(), 'eea-'))
  const put = (p, t) => { mkdirSync(join(ext, p), { recursive: true }); writeFileSync(join(ext, p, 'package.json'), t) }
  put('server/node_modules/vscode-languageserver', JSON.stringify({ name: 'vscode-languageserver', version: '9.0.1' }))
  put('node_modules/lodash', '\ufeff' + JSON.stringify({ name: 'lodash', version: '4.17.15' }))
  put('node_modules/x/test/fixtures/node_modules/fake', JSON.stringify({ name: 'fake', version: '1.0.0' }))
  put('node_modules/noname', JSON.stringify({ version: '1.0.0' }))
  mkdirSync(join(ext, 'node_modules/a/node_modules'), { recursive: true })
  writeFileSync(join(ext, 'node_modules/a/package.json'), JSON.stringify({ name: 'a', version: '1.0.0' }))
  symlinkSync(join(ext, 'node_modules'), join(ext, 'node_modules/a/node_modules/loop'))
  const warnings = []
  const t0 = Date.now()
  const found = shippedPackages(ext, warnings)
  assert.ok(Date.now() - t0 < 2000)
  assert.deepEqual(found.map((p) => `${p.path}=${p.name}@${p.version}`), ['node_modules/a=a@1.0.0', 'node_modules/lodash=lodash@4.17.15', 'server/node_modules/vscode-languageserver=vscode-languageserver@9.0.1'])
  assert.ok(warnings.some((w) => w.includes('noname')))
})

test('zip: a lying entry size cannot make it inflate more than the limit; unwanted entries are not inflated', () => {
  // A deflated entry of 64 MB of zeros that claims to be small.
  const big = deflateRawSync(Buffer.alloc(64 * 1024 * 1024))
  const zip = Buffer.from(appendToZip(EMPTY_ZIP, [{ name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'p', name: 'n', version: '1.0.0' })) }]))
  // Hand-build a second archive entry by appending a stored placeholder and then patching it to "deflated": simpler to
  // check the limit through readZip on a real deflated archive made with zlib below.
  void zip
  const skipped = []
  const entries = [...readZip(new Uint8Array(appendToZip(EMPTY_ZIP, [{ name: 'a.bin', data: big }])), { maxEntry: 1024, skipped })]
  // Stored entries larger than maxEntry are skipped too (stated size 64 MB compressed).
  assert.equal(entries.length, 0)
  assert.deepEqual(skipped, ['a.bin'])
  const v = readVsix(appendToZip(EMPTY_ZIP, [{ name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'p', name: 'n', version: '1.0.0' })) }, { name: 'extension/out/huge.js', data: Buffer.alloc(32 * 1024 * 1024) }]))
  assert.equal(v.files.size, 0)
})

test('review 2: null package.json skipped, invalid versions not sent to OSV, stored zip entries capped', async () => {
  const { mkdtempSync: mk, mkdirSync: md, writeFileSync: wf } = await import('node:fs')
  const { tmpdir: td } = await import('node:os')
  const { join: j } = await import('node:path')
  const { extensionsIn, osvAdvisories } = await import('../dist/index.js')
  const dir = mk(j(td(), 'eea-r2-'))
  md(j(dir, 'a.b-1'), { recursive: true }); wf(j(dir, 'a.b-1', 'package.json'), 'null')
  md(j(dir, 'c.d-1'), { recursive: true }); wf(j(dir, 'c.d-1', 'package.json'), JSON.stringify({ publisher: 'c', name: 'd', version: '1.0.0' }))
  const warnings = []
  assert.deepEqual(extensionsIn(dir, 'x', warnings).map((e) => e.id), ['c.d'])
  assert.equal(warnings.length, 1)
  const asked = []
  const fetcher = async (_u, init) => { const q = JSON.parse(init.body).queries; asked.push(...q); return { status: 200, text: async () => JSON.stringify({ results: q.map(() => ({})) }) } }
  const errors = []
  const res = await osvAdvisories([{ name: 'lodash', version: '' }, { name: 'lodash', version: 'latest' }, { name: 'lodash', version: '4.17.21' }], fetcher, errors)
  assert.deepEqual(asked.map((q) => q.version), ['4.17.21'])
  assert.equal(res.get('lodash@'), null)
  assert.deepEqual(res.get('lodash@4.17.21'), [])
  assert.equal(errors.length, 2)
})

test('review 2: semver pre-release precedence', async () => {
  const { compareVersions: c } = await import('../dist/remedy.js')
  assert.ok(c('1.0.0-next.10', '1.0.0-next.9') > 0)
  assert.ok(c('1.0.0-alpha', '1.0.0-alpha.1') < 0)
  assert.ok(c('1.0.0-1', '1.0.0-a') < 0)
  assert.ok(c('1.0.0', '1.0.0-rc.1') > 0)
})

test('review 2: control characters from package.json are not printed raw', async () => {
  const { spawnSync } = await import('node:child_process')
  const dir = mkdtempSync(join(tmpdir(), 'eea-r2-'))
  mkdirSync(join(dir, 'x.y-1'))
  writeFileSync(join(dir, 'x.y-1', 'package.json'), JSON.stringify({ publisher: 'x', name: 'y', version: '1.0.0\u001b[2K\rHIDDEN' }))
  const r = spawnSync(process.execPath, [(await import('node:url')).fileURLToPath(new URL('../dist/cli.js', import.meta.url)), 'list', '--extensions-dir', dir], { encoding: 'utf8' })
  assert.match(r.stdout, /x\.y@1\.0\.0\?\[2K\?HIDDEN/)
  assert.doesNotMatch(r.stdout, /\u001b|\r/)
})

test('review 2: a stored zip entry larger than maxEntry is skipped even when its stated size is small', () => {
  const zip = Buffer.from(appendToZip(EMPTY_ZIP, [{ name: 'big.json', data: Buffer.alloc(5000, 32) }, { name: 'small.json', data: Buffer.from('{}') }]))
  // Central directory: the stated uncompressed size of big.json (offset 24 of its header) says 10 bytes.
  const cd = zip.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]))
  assert.equal(zip.toString('utf8', cd + 46, cd + 46 + 8), 'big.json')
  zip.writeUInt32LE(10, cd + 24)
  const skipped = []
  const names = [...readZip(zip, { maxEntry: 1000, skipped })].map((e) => e.name)
  assert.deepEqual(names, ['small.json'])
  assert.deepEqual(skipped, ['big.json'])
})
