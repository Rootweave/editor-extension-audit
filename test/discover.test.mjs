import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { environmentFolders, installedExtensions } from '../dist/index.js'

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

test('discovery: VSCODE_EXTENSIONS, else VSCODE_PORTABLE/extensions, as VS Code reads them (not twice)', () => {
  const home = mkdtempSync(join(tmpdir(), 'eea-'))
  const other = mkdtempSync(join(tmpdir(), 'eea-portable-'))
  const ext = (folder, dir, manifest) => { mkdirSync(join(folder, dir), { recursive: true }); writeFileSync(join(folder, dir, 'package.json'), JSON.stringify(manifest)) }
  ext(join(other, 'extensions'), 'a.b-1.0.0', { publisher: 'a', name: 'b', version: '1.0.0' })
  ext(join(home, '.vscode/extensions'), 'c.d-2.0.0', { publisher: 'c', name: 'd', version: '2.0.0' })
  assert.deepEqual(environmentFolders({}), [])
  assert.deepEqual(environmentFolders({ VSCODE_EXTENSIONS: '/x', VSCODE_PORTABLE: '/y' }), [['VSCODE_EXTENSIONS', '/x']])
  assert.deepEqual(environmentFolders({ VSCODE_EXTENSIONS: '', VSCODE_PORTABLE: '/y' }), [['portable', join('/y', 'extensions')]])
  const ids = (env) => installedExtensions(home, [], env).map((e) => `${e.editor}:${e.id}`)
  assert.deepEqual(ids({ VSCODE_PORTABLE: other }), ['vscode:c.d', 'portable:a.b'])
  assert.deepEqual(ids({ VSCODE_EXTENSIONS: join(other, 'extensions') }), ['vscode:c.d', 'VSCODE_EXTENSIONS:a.b'])
  // The same folder as an editor's: listed once.
  assert.deepEqual(ids({ VSCODE_EXTENSIONS: join(home, '.vscode/extensions') }), ['vscode:c.d'])
  assert.deepEqual(ids(undefined), ['vscode:c.d'])
})

test('discovery: Positron and OpenVSCode Server folders', () => {
  const home = mkdtempSync(join(tmpdir(), 'eea-'))
  for (const [rel, n] of [['.positron/extensions', 'p'], ['.openvscode-server/extensions', 'o']]) { mkdirSync(join(home, rel, `x.${n}-1.0.0`), { recursive: true }); writeFileSync(join(home, rel, `x.${n}-1.0.0`, 'package.json'), JSON.stringify({ publisher: 'x', name: n, version: '1.0.0' })) }
  assert.deepEqual(installedExtensions(home).map((e) => `${e.editor}:${e.id}`), ['positron:x.p', 'openvscode-server:x.o'])
})
