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
  const r = await auditExtensions(installedExtensions(home), { fetch: ok, remedy: false, detection: null })
  assert.equal(r.incomplete, false)
  assert.deepEqual(r.extensions[0].findings.map((f) => `${f.package}@${f.version}:${f.advisories}`), ['send@0.17.2:GHSA-send'])
  const bad = async () => ({ status: 503, text: async () => '' })
  assert.equal((await auditExtensions(installedExtensions(home), { fetch: bad, remedy: false, detection: null })).incomplete, true)
})

test('remedy: the newest stable Open VSX version for the platform; fixed / no longer shipped / still affected', async () => {
  const { appendToZip, EMPTY_ZIP } = await import('../dist/zip.js')
  const vsix = appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'ritwickdey', name: 'LiveServer', version: '5.8.0' })) },
    { name: 'extension/node_modules/send/package.json', data: Buffer.from(JSON.stringify({ name: 'send', version: '0.19.0' })) },
    { name: 'extension/node_modules/@scope/x/package.json', data: Buffer.from(JSON.stringify({ name: '@scope/x', version: '1.0.0' })) }
  ])
  const base = 'https://open-vsx.org/api/ritwickdey/LiveServer'
  const fetch = async (url, init) => {
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.version === '0.17.2' || q.package.name === 'ms' || q.package.name === '@scope/x' ? { vulns: [{ id: 'GHSA-x' }] } : q.version === '0.19.0' ? { vulns: [{ id: 'GHSA-other' }] } : {})) }) }
    if (url === `${base}/versions?size=50`) return { status: 200, text: async () => JSON.stringify({ versions: { '5.9.0': '', '5.8.0': '', '5.7.10': '', '5.0.0': '' } }) }
    if (url === `${base}/5.9.0`) return { status: 200, text: async () => JSON.stringify({ version: '5.9.0', preRelease: true }) }
    if (url === `${base}/5.8.0`) return { status: 200, text: async () => JSON.stringify({ version: '5.8.0', verified: true, files: { download: `${base}/5.8.0/file/x.vsix` } }) }
    return { status: 404, text: async () => '' }
  }
  const r = await auditExtensions(installedExtensions(home), { fetch, bytes: async () => vsix, detection: null })
  assert.deepEqual(r.extensions[0].remedy, { newer: '5.8.0', registry: 'open-vsx', verified: true, stillAffected: ['@scope/x@1.0.0'], otherAdvisories: ['send@0.17.2'], notShipped: ['ms@2.1.1'], fixed: [], undetermined: [] })
})

test('CycloneDX: one component per extension, shipped packages nested, vulnerabilities by ref', async () => {
  const { toCycloneDX, shippedPackages } = await import('../dist/index.js')
  const ok = async (url, init) => ({ status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.package.name === 'send' ? { vulns: [{ id: 'GHSA-send' }] } : {})) }) })
  const exts = installedExtensions(home)
  const r = await auditExtensions(exts, { fetch: ok, remedy: false, detection: null })
  const bom = toCycloneDX(r, new Map(exts.map((e) => [e.path, shippedPackages(e.path)])), '0')
  assert.equal(bom.components.length, 1)
  assert.equal(bom.components[0].components.length, 3)
  assert.deepEqual(bom.vulnerabilities.map((v) => v.id), ['GHSA-send'])
  assert.ok(bom.components[0].components.some((c) => c['bom-ref'] === bom.vulnerabilities[0].affects[0].ref))
})
