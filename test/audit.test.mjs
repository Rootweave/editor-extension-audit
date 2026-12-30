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
  const r = await auditExtensions(installedExtensions(home), { fetch: ok })
  assert.equal(r.incomplete, false)
  assert.deepEqual(r.extensions[0].findings.map((f) => `${f.package}@${f.version}:${f.advisories}`), ['send@0.17.2:GHSA-send'])
  const bad = async () => ({ status: 503, text: async () => '' })
  assert.equal((await auditExtensions(installedExtensions(home), { fetch: bad })).incomplete, true)
})
