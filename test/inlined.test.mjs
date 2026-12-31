import { test } from 'node:test'
import assert from 'node:assert/strict'
import { inlinedPackages } from '../dist/inlined.js'

test('inlined packages through an injected detection: versions from the files, else the repository lockfile at the version tag', async () => {
  const detection = {
    packageFiles: () => new Map([['dist/extension.js', '// node_modules/ws/index.js\n']]),
    reachableFiles: () => new Set(['dist/extension.js']),
    detectInlined: () => [{ name: 'dompurify', version: '3.2.6', evidence: [{ kind: 'license-banner' }] }, { name: 'ws', version: null, evidence: [{ kind: 'bundler-comment' }] }, { name: 'semver', version: null, evidence: [{ kind: 'sourcemap' }] }],
    lockAtRefs: async (label, repo, refs) => { assert.deepEqual(refs.map((r) => r[0]), ['v1.2.3', '1.2.3']); return { ref: 'v1.2.3', file: 'package-lock.json', versions: new Map([['ws', new Set(['8.0.0'])], ['semver', new Set(['6.3.1', '7.6.0'])]]) } }
  }
  const ext = { id: 'pub.ext', publisher: 'pub', name: 'ext', version: '1.2.3', path: '/x', editor: 'vscode' }
  const found = await inlinedPackages(ext, { repository: 'https://github.com/pub/ext' }, detection, async () => ({ status: 404, text: async () => '' }), [], [])
  assert.deepEqual(found.map((i) => [i.name, i.version, i.candidates ?? null]), [['dompurify', '3.2.6', null], ['ws', '8.0.0', null], ['semver', null, ['6.3.1', '7.6.0']]])
})

test('audit with inlined packages: exact findings, candidates only when all are affected, CycloneDX links the inlined copy', async () => {
  const { mkdirSync, mkdtempSync, writeFileSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const { auditExtensions, toCycloneDX, shippedPackages } = await import('../dist/index.js')
  const root = mkdtempSync(join(tmpdir(), 'eea-inl-'))
  const path = join(root, 'pub.ext-1.0.0')
  mkdirSync(join(path, 'node_modules', 'dompurify'), { recursive: true })
  writeFileSync(join(path, 'package.json'), JSON.stringify({ publisher: 'pub', name: 'ext', version: '1.0.0', main: './dist/extension.js', repository: 'https://github.com/pub/ext' }))
  // The same name@version shipped as well: two components (shipped, inlined), each linked to the advisory.
  writeFileSync(join(path, 'node_modules', 'dompurify', 'package.json'), JSON.stringify({ name: 'dompurify', version: '3.0.0' }))
  const detection = {
    packageFiles: () => new Map([['dist/extension.js', '']]),
    reachableFiles: () => new Set(['dist/extension.js']),
    detectInlined: () => [
      { name: 'dompurify', version: '3.0.0', evidence: [{ kind: 'license-banner', file: 'dist/extension.js' }] },
      { name: 'semver', version: null, evidence: [{ kind: 'bundler-comment', file: 'dist/extension.js' }] },
      { name: 'minimatch', version: null, evidence: [{ kind: 'bundler-comment', file: 'dist/extension.js' }] }
    ],
    lockAtRefs: async () => ({ ref: 'v1.0.0', file: 'package-lock.json', versions: new Map([['semver', new Set(['7.5.1', '5.7.1'])], ['minimatch', new Set(['3.0.4', '9.0.5'])]]) })
  }
  const vulns = { 'dompurify@3.0.0': ['GHSA-dp'], 'semver@5.7.1': ['GHSA-sv'], 'semver@7.5.1': ['GHSA-sv'], 'minimatch@3.0.4': ['GHSA-mm'] }
  const fetch = async (url, init) => ({ status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (vulns[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })) })) }) })
  const ext = { id: 'pub.ext', publisher: 'pub', name: 'ext', version: '1.0.0', path, editor: 'vscode' }
  const r = await auditExtensions([ext], { fetch, detection, remedy: false })
  assert.equal(r.inlinedDetection, true)
  const e = r.extensions[0]
  assert.deepEqual(e.findings.map((f) => [f.how, f.package, f.version, f.path]), [['shipped', 'dompurify', '3.0.0', 'node_modules/dompurify'], ['inlined', 'dompurify', '3.0.0', 'dist/extension.js']])
  assert.deepEqual(e.possible, [{ package: 'semver', candidates: ['5.7.1', '7.5.1'], how: 'inlined', path: 'dist/extension.js', advisories: ['GHSA-sv'] }])
  const bom = toCycloneDX(r, new Map([[path, shippedPackages(path)]]), '0.0.0')
  const nested = bom.components[0].components
  assert.deepEqual(nested.map((c) => c.name), ['dompurify', 'dompurify'])
  assert.deepEqual(bom.vulnerabilities, [{ id: 'GHSA-dp', source: { name: 'OSV', url: 'https://osv.dev/vulnerability/GHSA-dp' }, affects: nested.map((c) => ({ ref: c['bom-ref'] })) }])
  // Without detection: nothing inlined, and the result says so.
  const none = await auditExtensions([ext], { fetch, detection: null, remedy: false })
  assert.equal(none.inlinedDetection, false)
  assert.equal(none.extensions[0].inlined, undefined)
})
