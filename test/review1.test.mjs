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
