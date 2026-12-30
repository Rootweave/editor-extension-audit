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
