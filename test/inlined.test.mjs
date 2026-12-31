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
  assert.deepEqual(nested.map((c) => c.name), ['dompurify', 'dompurify', 'semver', 'minimatch'])
  assert.deepEqual(bom.vulnerabilities, [
    { id: 'GHSA-sv', source: { name: 'OSV', url: 'https://osv.dev/vulnerability/GHSA-sv' }, affects: [{ ref: nested[2]['bom-ref'] }] },
    { id: 'GHSA-dp', source: { name: 'OSV', url: 'https://osv.dev/vulnerability/GHSA-dp' }, affects: nested.slice(0, 2).map((c) => ({ ref: c['bom-ref'] })) }
  ])
  // Without detection: nothing inlined, and the result says so.
  const none = await auditExtensions([ext], { fetch, detection: null, remedy: false })
  assert.equal(none.inlinedDetection, false)
  assert.equal(none.extensions[0].inlined, undefined)
})

test('vsix audit with inlined packages, and the remedy for them in the newer Open VSX version', async () => {
  const { auditVsix } = await import('../dist/index.js')
  const { appendToZip, EMPTY_ZIP } = await import('../dist/zip.js')
  const vsixOf = (version, bundle) => appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'pub', name: 'ext', version, main: './dist/extension.js' })) },
    { name: 'extension/dist/extension.js', data: Buffer.from(bundle) },
    { name: 'extension/node_modules/q/index.js', data: Buffer.from('ignored') },
    { name: 'extension/node_modules/q/package.json', data: Buffer.from(JSON.stringify({ name: 'q', version: '1.0.0' })) },
    { name: 'extension/media/logo.png', data: Buffer.from('png') }
  ])
  // A stand-in detection: "name@version" lines in dist/extension.js; "name@?" without a version.
  const seen = []
  const detection = {
    packageFiles: () => { throw new Error('not for .vsix') },
    reachableFiles: (_m, files) => new Set(files.keys()),
    detectInlined: (_m, files) => {
      seen.push([...files.keys()].sort())
      return (files.get('dist/extension.js') ?? '').split('\n').filter(Boolean).map((l) => { const [name, v] = l.split('@'); return { name, version: v === '?' ? null : v, evidence: [{ kind: 'bundler-comment', file: 'dist/extension.js' }] } })
    },
    lockAtRefs: async () => null
  }
  const vulns = { 'dompurify@3.0.0': ['GHSA-dp'], 'semver@5.7.1': ['GHSA-sv'], 'ws@8.0.0': ['GHSA-ws'], 'ws@8.1.0': ['GHSA-ws'] }
  const newer = vsixOf('2.0.0', 'dompurify@3.3.0\nws@8.1.0\nother@1.0.0\n')
  const base = 'https://open-vsx.org/api/pub/ext'
  const fetch = async (url, init) => {
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (vulns[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })) })) }) }
    if (url === `${base}/versions?size=50`) return { status: 200, text: async () => JSON.stringify({ versions: { '2.0.0': '', '1.0.0': '' } }) }
    if (url === `${base}/2.0.0`) return { status: 200, text: async () => JSON.stringify({ version: '2.0.0', verified: true, files: { download: `${base}/2.0.0/file/x.vsix` } }) }
    return { status: 404, text: async () => '' }
  }
  const r = await auditVsix([{ path: 'a.vsix', bytes: vsixOf('1.0.0', 'dompurify@3.0.0\nsemver@5.7.1\nws@8.0.0\n') }], { fetch, detection, bytes: async () => newer })
  // The extension's own code and manifests only (no node_modules, no images).
  assert.deepEqual(seen[0], ['dist/extension.js', 'package.json'])
  const e = r.extensions[0]
  assert.deepEqual(e.findings.map((f) => `${f.how}:${f.package}@${f.version}`), ['inlined:dompurify@3.0.0', 'inlined:semver@5.7.1', 'inlined:ws@8.0.0'])
  assert.deepEqual(e.remedy, { newer: '2.0.0', registry: 'open-vsx', verified: true, stillAffected: ['ws@8.0.0 (inlined)'], otherAdvisories: [], notShipped: ['semver@5.7.1 (inlined)'], fixed: ['dompurify@3.0.0 (inlined)'], undetermined: [] })
  // A newer version whose files name nothing (or only without versions): cannot tell.
  const r2 = await auditVsix([{ path: 'a.vsix', bytes: vsixOf('1.0.0', 'dompurify@3.0.0\nws@8.0.0\n') }], { fetch, detection, bytes: async () => vsixOf('2.0.0', '') })
  assert.deepEqual(r2.extensions[0].remedy.undetermined, ['dompurify@3.0.0 (inlined)', 'ws@8.0.0 (inlined)'])
  assert.equal(r2.incomplete, false)
  // Named without a version: cannot tell; not named while others are: no longer inlined.
  const r2b = await auditVsix([{ path: 'a.vsix', bytes: vsixOf('1.0.0', 'dompurify@3.0.0\nws@8.0.0\n') }], { fetch, detection, bytes: async () => vsixOf('2.0.0', 'ws@?\n') })
  assert.deepEqual([r2b.extensions[0].remedy.undetermined, r2b.extensions[0].remedy.notShipped], [['ws@8.0.0 (inlined)'], ['dompurify@3.0.0 (inlined)']])
  // An unreadable file: reported, the result incomplete.
  const r3 = await auditVsix([{ path: 'bad.vsix', bytes: new Uint8Array([1, 2, 3]) }], { fetch, detection: null })
  assert.equal(r3.incomplete, true)
  assert.equal(r3.extensions.length, 0)
})

test('version tags from the ref advertisement: exact first, then tags with the version as a part (own or generic prefix, no pre-release), naming the extension first', async () => {
  const { versionTags } = await import('../dist/inlined.js')
  const sha = 'a'.repeat(40)
  const refs = ['refs/heads/main', 'refs/tags/v1.2.30', 'refs/tags/other@1.2.3', 'refs/tags/myext@1.2.3', 'refs/tags/v1.2.3-vsix', 'refs/tags/v1.2.3-vsix^{}', 'refs/tags/1.2.3.1', 'refs/tags/v1.2.3-rc.1', 'refs/tags/1.2.3-beta', 'refs/tags/server-v1.2.3'].map((r) => `003f${sha} ${r}\n`).join('')
  const fetcher = async (url) => (url === 'https://github.com/o/r.git/info/refs?service=git-upload-pack' ? { status: 200, text: async () => `001e# service=git-upload-pack\n0000${refs}0000` } : { status: 404, text: async () => '' })
  assert.deepEqual(await versionTags('https://github.com/o/r', '1.2.3', fetcher, 'myext'), ['myext@1.2.3', 'v1.2.3-vsix'])
  assert.equal(await versionTags('https://github.com/o/x', '1.2.3', fetcher), null)
  assert.equal(await versionTags('https://github.com/../x', '1.2.3', fetcher), null)
  assert.equal(await versionTags('https://example.com/o/r', '1.2.3', fetcher), null)
})

test('lockfile in a folder of the repository: found by the extension package.json at the version tag', async () => {
  const sha = 'b'.repeat(40)
  const fetcher = async (url) => {
    if (url === 'https://github.com/o/r.git/info/refs?service=git-upload-pack') return { status: 200, text: async () => `003f${sha} refs/tags/release-v1.2.3\n0000` }
    if (url === 'https://raw.githubusercontent.com/o/r/release-v1.2.3/extension/package.json') return { status: 200, text: async () => JSON.stringify({ publisher: 'Pub', name: 'ext' }) }
    return { status: 404, text: async () => '' }
  }
  const calls = []
  const detection = {
    packageFiles: () => new Map(),
    reachableFiles: () => new Set(),
    detectInlined: () => [{ name: 'ws', version: null, evidence: [{ kind: 'bundler-comment', file: 'dist/x.js' }] }],
    repositoryLocation: (r) => ((typeof r === 'string' ? r : r?.url ?? '').includes('github.com/o/r') ? { repository: 'o/r', raw: (ref, file) => `https://raw.githubusercontent.com/o/r/${ref}/${file}` } : null),
    lockAtRefs: async (label, repo, refs, _f, notes) => {
      calls.push([repo?.directory ?? null, refs.map((x) => x[0])])
      if (repo?.directory === 'extension') return { ref: refs[0][0], file: 'extension/package-lock.json', versions: new Map([['ws', new Set(['8.17.1'])]]) }
      notes.push(`${label}: no lockfile`)
      return null
    }
  }
  const notes = []
  const ext = { id: 'pub.ext', publisher: 'pub', name: 'ext', version: '1.2.3', path: '/x', editor: 'vsix' }
  const found = await inlinedPackages(ext, { repository: 'https://github.com/o/r' }, detection, fetcher, notes, [])
  assert.deepEqual(calls, [['extension', ['release-v1.2.3']]])
  assert.deepEqual(found.map((i) => [i.name, i.version]), [['ws', '8.17.1']])
  assert.deepEqual(notes, [])
})

test('GitLab-hosted extension: tags from gitlab.com, lockfile through the detection', async () => {
  const sha = 'c'.repeat(40)
  const fetcher = async (url) => (url === 'https://gitlab.com/g/sub/ext.git/info/refs?service=git-upload-pack' ? { status: 200, text: async () => `003f${sha} refs/tags/v7.11.1\n0000` } : { status: 404, text: async () => '' })
  const seen = []
  const detection = {
    packageFiles: () => new Map(),
    reachableFiles: () => new Set(),
    detectInlined: () => [{ name: 'ws', version: null, evidence: [{ kind: 'sourcemap', file: 'dist/x.js.map' }] }],
    repositoryLocation: (r) => (r === 'https://gitlab.com/g/sub/ext' ? { repository: 'gitlab.com/g/sub/ext', raw: (ref, file) => `https://gitlab.com/g/sub/ext/-/raw/${ref}/${file}` } : null),
    lockAtRefs: async (_l, _r, refs) => { seen.push(refs.map((x) => x[0])); return { ref: 'v7.11.1', file: 'package-lock.json', versions: new Map([['ws', new Set(['8.18.0'])]]) } }
  }
  const ext = { id: 'gitlab.ext', publisher: 'GitLab', name: 'ext', version: '7.11.1', path: '/x', editor: 'vsix' }
  const found = await inlinedPackages(ext, { repository: 'https://gitlab.com/g/sub/ext' }, detection, fetcher, [], [])
  assert.deepEqual(seen, [['v7.11.1']])
  assert.deepEqual(found.map((i) => [i.name, i.version]), [['ws', '8.18.0']])
})

test('root lockfile used only when the root package.json is the extension\'s; else the extension folder', async () => {
  const sha = 'd'.repeat(40)
  const files = {
    'https://github.com/o/r.git/info/refs?service=git-upload-pack': `003f${sha} refs/tags/v2.0.0\n0000`,
    'https://raw.githubusercontent.com/o/r/v2.0.0/package.json': JSON.stringify({ name: 'tooling-root', private: true }),
    'https://raw.githubusercontent.com/o/r/v2.0.0/client/package.json': JSON.stringify({ publisher: 'p', name: 'lsp' })
  }
  const fetcher = async (url) => (url in files ? { status: 200, text: async () => files[url] } : { status: 404, text: async () => '' })
  const dirs = []
  const detection = {
    packageFiles: () => new Map(),
    reachableFiles: () => new Set(),
    detectInlined: () => [{ name: 'ws', version: null, evidence: [{ kind: 'sourcemap', file: 'out/x.js.map' }] }],
    repositoryLocation: () => ({ repository: 'o/r', raw: (ref, file) => `https://raw.githubusercontent.com/o/r/${ref}/${file}` }),
    lockAtRefs: async (_l, repo) => { dirs.push(repo?.directory ?? null); return null }
  }
  const ext = { id: 'p.lsp', publisher: 'p', name: 'lsp', version: '2.0.0', path: '/x', editor: 'vsix' }
  await inlinedPackages(ext, { repository: 'https://github.com/o/r' }, detection, fetcher, [], [])
  assert.deepEqual(dirs, ['client'])
  // The root package.json is the extension's: the root.
  files['https://raw.githubusercontent.com/o/r/v2.0.0/package.json'] = JSON.stringify({ publisher: 'P', name: 'LSP' })
  dirs.length = 0
  await inlinedPackages(ext, { repository: 'https://github.com/o/r' }, detection, fetcher, [], [])
  assert.deepEqual(dirs, [null])
})

test('remedy: a package that moved between node_modules and the bundle is still found in the newer version', async () => {
  const { auditVsix } = await import('../dist/index.js')
  const { appendToZip, EMPTY_ZIP } = await import('../dist/zip.js')
  const vsixOf = (version, bundle, shipped) => appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'pub', name: 'ext', version })) },
    { name: 'extension/dist/extension.js', data: Buffer.from(bundle) },
    ...shipped.map(([n, v]) => ({ name: `extension/node_modules/${n}/package.json`, data: Buffer.from(JSON.stringify({ name: n, version: v })) }))
  ])
  const detection = {
    packageFiles: () => new Map(),
    reachableFiles: (_m, files) => new Set(files.keys()),
    detectInlined: (_m, files) => (files.get('dist/extension.js') ?? '').split('\n').filter(Boolean).map((l) => { const [name, v] = l.split('@'); return { name, version: v, evidence: [{ kind: 'bundler-comment', file: 'dist/extension.js' }] } }),
    lockAtRefs: async () => null
  }
  const vulns = { 'lodash@4.17.15': ['GHSA-l'], 'ws@8.0.0': ['GHSA-w'] }
  const base = 'https://open-vsx.org/api/pub/ext'
  const fetch = async (url, init) => {
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (vulns[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })) })) }) }
    if (url === `${base}/versions?size=50`) return { status: 200, text: async () => JSON.stringify({ versions: { '2.0.0': '', '1.0.0': '' } }) }
    if (url === `${base}/2.0.0`) return { status: 200, text: async () => JSON.stringify({ version: '2.0.0', verified: true, files: { download: `${base}/2.0.0/file/x.vsix` } }) }
    return { status: 404, text: async () => '' }
  }
  // 1.0.0 ships lodash 4.17.15 and inlines ws 8.0.0; 2.0.0 inlines that lodash and ships that ws.
  const r = await auditVsix([{ path: 'a.vsix', bytes: vsixOf('1.0.0', 'ws@8.0.0\n', [['lodash', '4.17.15']]) }], { fetch, detection, bytes: async () => vsixOf('2.0.0', 'lodash@4.17.15\nother@1.0.0\n', [['ws', '8.0.0']]) })
  assert.deepEqual(r.extensions[0].remedy.stillAffected.sort(), ['lodash@4.17.15', 'ws@8.0.0 (inlined)'])
  assert.deepEqual(r.extensions[0].remedy.notShipped, [])
})

test('ownFiles: code and package.json files outside node_modules and .git, no symbolic links', async () => {
  const { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const { ownFiles } = await import('../dist/inlined.js')
  const root = mkdtempSync(join(tmpdir(), 'eea-own-'))
  for (const f of ['package.json', 'dist/a.js', 'dist/a.js.map', 'dist/b.mjs', 'media/x.png', 'node_modules/q/index.js', '.git/x.js']) { mkdirSync(join(root, f, '..'), { recursive: true }); writeFileSync(join(root, f), 'x') }
  try { symlinkSync(join(root, 'dist', 'a.js'), join(root, 'dist', 'link.js')) } catch {}
  assert.deepEqual([...ownFiles(root).keys()].sort(), ['dist/a.js', 'dist/a.js.map', 'dist/b.mjs', 'package.json'])
})

test('candidate versions narrowed by module comparison (detection.chooseVersion) when the bundle delimits modules', async () => {
  const code = '// node_modules/semver/index.js\nvar x = 1;\n'
  const asked = []
  const detection = {
    reachableFiles: () => new Set(['dist/x.js']),
    detectInlined: () => [
      { name: 'semver', version: null, evidence: [{ kind: 'bundler-comment', file: 'dist/x.js' }], modules: [{ file: 'dist/x.js', path: 'index.js', start: 0, end: code.length }] },
      { name: 'ws', version: null, evidence: [{ kind: 'sourcemap', file: 'dist/x.js.map' }] }
    ],
    lockAtRefs: async () => ({ ref: 'v1.0.0', file: 'package-lock.json', versions: new Map([['semver', new Set(['5.7.1', '7.5.1', '6.3.1'])], ['ws', new Set(['7.5.10', '8.17.1'])]]) }),
    chooseVersion: async (name, candidates, modules) => { asked.push([name, candidates, modules.map((m) => m.code)]); return name === 'semver' ? { version: '7.5.1', remaining: ['7.5.1'] } : { version: null, remaining: candidates } },
    cachedBytes: () => async () => null
  }
  const ext = { id: 'p.e', publisher: 'p', name: 'e', version: '1.0.0', path: '/x', editor: 'vsix' }
  const found = await inlinedPackages(ext, {}, detection, async () => ({ status: 404, text: async () => '' }), [], [], new Map([['dist/x.js', code]]))
  assert.deepEqual(asked, [['semver', ['5.7.1', '6.3.1', '7.5.1'], [code]]])
  assert.deepEqual(found.map((i) => [i.name, i.version, i.candidates ?? null, i.how]), [['semver', '7.5.1', null, ['bundler-comment', 'upstream-lockfile', 'module-comparison']], ['ws', null, ['7.5.10', '8.17.1'], ['sourcemap', 'upstream-lockfile']]])
})
