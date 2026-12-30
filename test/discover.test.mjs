import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { installedExtensions } from '../dist/index.js'

test('installed extensions of several editors; obsolete folders and broken manifests skipped', () => {
  const home = mkdtempSync(join(tmpdir(), 'eea-'))
  const ext = (rel, dir, manifest) => { mkdirSync(join(home, rel, dir), { recursive: true }); if (manifest !== null) writeFileSync(join(home, rel, dir, 'package.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest)) }
  ext('.vscode/extensions', 'ms-python.python-2026.14.0', { publisher: 'ms-python', name: 'python', version: '2026.14.0' })
  ext('.vscode/extensions', 'ms-python.python-2026.12.0', { publisher: 'ms-python', name: 'python', version: '2026.12.0' })
  writeFileSync(join(home, '.vscode/extensions', '.obsolete'), JSON.stringify({ 'ms-python.python-2026.12.0': true }))
  ext('.cursor/extensions', 'GitLab.gitlab-workflow-7.11.1', { publisher: 'GitLab', name: 'gitlab-workflow', version: '7.11.1' })
  ext('.cursor/extensions', 'broken', '{ not json')
  ext('.cursor/extensions', 'nomanifest', null)
  const warnings = []
  const found = installedExtensions(home, warnings)
  assert.deepEqual(found.map((e) => `${e.editor}:${e.id}@${e.version}`), ['vscode:ms-python.python@2026.14.0', 'cursor:gitlab.gitlab-workflow@7.11.1'])
  assert.equal(warnings.length, 2)
})

test('discovery: .obsolete without case, extensions.json lists what is installed', () => {
  const home = mkdtempSync(join(tmpdir(), 'eea-'))
  const ext = (dir, manifest) => { mkdirSync(join(home, '.vscode/extensions', dir), { recursive: true }); writeFileSync(join(home, '.vscode/extensions', dir, 'package.json'), JSON.stringify(manifest)) }
  ext('GitLab.gitlab-workflow-3.0.0', { publisher: 'GitLab', name: 'gitlab-workflow', version: '3.0.0' })
  ext('gitlab.gitlab-workflow-7.11.1', { publisher: 'GitLab', name: 'gitlab-workflow', version: '7.11.1' })
  ext('old.leftover-1.0.0', { publisher: 'old', name: 'leftover', version: '1.0.0' })
  writeFileSync(join(home, '.vscode/extensions', '.obsolete'), JSON.stringify({ 'gitlab.gitlab-workflow-3.0.0': true }))
  writeFileSync(join(home, '.vscode/extensions', 'extensions.json'), JSON.stringify([{ identifier: { id: 'gitlab.gitlab-workflow' }, relativeLocation: 'gitlab.gitlab-workflow-7.11.1' }]))
  assert.deepEqual(installedExtensions(home).map((e) => `${e.id}@${e.version}`), ['gitlab.gitlab-workflow@7.11.1'])
})

test('discovery: remote servers and Codespaces folders', () => {
  const home = mkdtempSync(join(tmpdir(), 'eea-'))
  for (const [rel, dir] of [['.vscode-server/extensions', 'a.one-1.0.0'], ['.vscode-remote/extensions', 'b.two-2.0.0'], ['.cursor-server/extensions', 'c.three-3.0.0']]) {
    mkdirSync(join(home, rel, dir), { recursive: true })
    const [pub, rest] = dir.split('.')
    const [name, version] = rest.split('-')
    writeFileSync(join(home, rel, dir, 'package.json'), JSON.stringify({ publisher: pub, name, version }))
  }
  assert.deepEqual(installedExtensions(home).map((e) => `${e.editor}:${e.id}`).sort(), ['cursor-server:c.three', 'vscode-remote:b.two', 'vscode-server:a.one'])
})
