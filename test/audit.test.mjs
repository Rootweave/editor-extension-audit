import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { auditExtensions, installedExtensions, shippedPackages } from '../dist/index.js'

const home = mkdtempSync(join(tmpdir(), 'eea-'))
const put = (p, obj) => { mkdirSync(join(home, p), { recursive: true }); writeFileSync(join(home, p, 'package.json'), JSON.stringify(obj)) }
put('.vscode/extensions/ritwickdey.liveserver-5.7.10', { publisher: 'ritwickdey', name: 'LiveServer', version: '5.7.10' })
put('.vscode/extensions/ritwickdey.liveserver-5.7.10/node_modules/send', { name: 'send', version: '0.17.2' })
put('.vscode/extensions/ritwickdey.liveserver-5.7.10/node_modules/send/node_modules/ms', { name: 'ms', version: '2.1.1' })
put('.vscode/extensions/ritwickdey.liveserver-5.7.10/node_modules/@scope/x', { name: '@scope/x', version: '1.0.0' })

test('shipped packages: nested and scoped node_modules', () => {
  const ext = installedExtensions(home)[0]
  assert.deepEqual(shippedPackages(ext.path).map((p) => `${p.path}=${p.name}@${p.version}`), ['node_modules/@scope/x=@scope/x@1.0.0', 'node_modules/send=send@0.17.2', 'node_modules/send/node_modules/ms=ms@2.1.1'])
})

test('audit: OSV findings per extension; a failed OSV answer is incomplete', async () => {
  const ok = async (url, init) => ({ status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.package.name === 'send' ? { vulns: [{ id: 'GHSA-send' }] } : {})) }) })
  const r = await auditExtensions(installedExtensions(home), { fetch: ok, remedy: false })
  assert.equal(r.incomplete, false)
  assert.deepEqual(r.extensions[0].findings.map((f) => `${f.package}@${f.version}:${f.advisories}`), ['send@0.17.2:GHSA-send'])
  const bad = async () => ({ status: 503, text: async () => '' })
  assert.equal((await auditExtensions(installedExtensions(home), { fetch: bad, remedy: false })).incomplete, true)
})

test('remedy: the newest Open VSX version, and which affected packages it still ships', async () => {
  const { appendToZip, EMPTY_ZIP } = await import('../dist/zip.js')
  const vsix = appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'ritwickdey', name: 'LiveServer', version: '5.8.0' })) },
    { name: 'extension/node_modules/send/package.json', data: Buffer.from(JSON.stringify({ name: 'send', version: '0.19.0' })) }
  ])
  const fetch = async (url, init) => url.endsWith('querybatch')
    ? { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.version === '0.17.2' || q.package.name === 'ms' ? { vulns: [{ id: 'GHSA-x' }] } : q.version === '0.19.0' ? { vulns: [{ id: 'GHSA-other' }] } : {})) }) }
    : url === 'https://open-vsx.org/api/ritwickdey/LiveServer' ? { status: 200, text: async () => JSON.stringify({ version: '5.8.0', files: { download: 'https://open-vsx.org/api/ritwickdey/LiveServer/5.8.0/file/x.vsix' } }) } : { status: 404, text: async () => '' }
  const r = await auditExtensions(installedExtensions(home), { fetch, bytes: async () => vsix })
  // send 0.19.0 has another advisory, not GHSA-x: fixed for this finding; ms is gone.
  assert.deepEqual(r.extensions[0].remedy, { latest: '5.8.0', registry: 'open-vsx', stillAffected: [] })
})

test('CycloneDX: one component per extension, shipped packages nested, vulnerabilities by ref', async () => {
  const { toCycloneDX, shippedPackages } = await import('../dist/index.js')
  const ok = async (url, init) => ({ status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.package.name === 'send' ? { vulns: [{ id: 'GHSA-send' }] } : {})) }) })
  const exts = installedExtensions(home)
  const r = await auditExtensions(exts, { fetch: ok, remedy: false })
  const bom = toCycloneDX(r, new Map(exts.map((e) => [e.path, shippedPackages(e.path)])), '0')
  assert.equal(bom.components.length, 1)
  assert.equal(bom.components[0].components.length, 3)
  assert.deepEqual(bom.vulnerabilities.map((v) => v.id), ['GHSA-send'])
  assert.ok(bom.components[0].components.some((c) => c['bom-ref'] === bom.vulnerabilities[0].affects[0].ref))
})
