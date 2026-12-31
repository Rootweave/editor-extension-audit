import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { checkVersion, openVsxLatest, recommendations, searchCandidates, stripJsonc } from '../dist/index.js'

const project = (text) => { const d = mkdtempSync(join(tmpdir(), 'eea-r5-')); mkdirSync(join(d, '.vscode')); writeFileSync(join(d, '.vscode', 'extensions.json'), text); return d }

test('recommendations: unreadable files and non-list recommendations are errors; CR ends a line comment', () => {
  assert.throws(() => recommendations(project('{ "recommendations": "a.b" }')), /not a list/)
  assert.throws(() => recommendations(project('{ broken')), /not readable JSON/)
  assert.deepEqual(recommendations(project('{ "unwantedRecommendations": ["x.y"] }')), [])
  assert.deepEqual(JSON.parse(stripJsonc('{\r// c\r"recommendations":["a.b"]\r}')), { recommendations: ['a.b'] })
})

test('searchCandidates: the release after last_affected; old ranges and majors kept under the cap', () => {
  const all = ['1.2.0', '1.2.1', '1.2.2', '1.2.3', '1.2.4', '1.3.0', '1.4.0', '2.0.0']
  assert.ok(searchCandidates(all, [{ type: 'SEMVER', events: [{ introduced: '0' }, { last_affected: '1.2.3' }] }]).includes('1.2.4'))
  const many = []
  for (let m = 1; m <= 3; m++) for (let k = 0; k <= 20; k++) many.push(`${m}.${k}.0`)
  const ranges = Array.from({ length: 15 }, (_, k) => ({ type: 'SEMVER', events: [{ introduced: `${1 + Math.floor(k / 5)}.${(k % 5) * 3}.0` }, { fixed: `${1 + Math.floor(k / 5)}.${(k % 5) * 3 + 2}.0` }] }))
  const c = searchCandidates(many, ranges)
  assert.equal(c.length, 24)
  assert.ok(c.includes('1.20.0') && c.some((v) => v.startsWith('1.') && v !== '1.20.0'))
})

test('checkVersion: identical code in several releases is not "confirmed"', async () => {
  const fp = { fingerprints: () => new Set(Array.from({ length: 50 }, (_, k) => k)), containment: (p, b) => { let m = 0; for (const h of p) if (b.has(h)) m++; return { share: m / p.size, matched: m, total: p.size } } }
  const same = async () => ({ prints: new Set(Array.from({ length: 50 }, (_, k) => k)) })
  const line = Array.from({ length: 21 }, (_, k) => `1.0.${k}`)
  const c = await checkVersion('p', '1.0.10', line, ['x'], fp, same)
  assert.equal(c.result, 'unknown')
  assert.equal(c.compared, 11)
})

test('openVsxLatest: a pre-release "latest" -> the newest stable version; none -> not audited', async () => {
  const base = 'https://open-vsx.org/api/a/b'
  const meta = { '0.5.0': { version: '0.5.0', preRelease: true }, '0.4.0': { version: '0.4.0', preRelease: true }, '0.3.0': { version: '0.3.0', files: { download: `${base}/0.3.0/file/x.vsix` } } }
  const fetcher = async (url) => {
    if (url === `${base}/latest`) return { status: 200, text: async () => JSON.stringify(meta['0.5.0']) }
    if (url === `${base}/versions?size=50`) return { status: 200, text: async () => JSON.stringify({ versions: { '0.5.0': '', '0.4.0': '', '0.3.0': '' } }) }
    const v = url.slice(base.length + 1)
    return meta[v] ? { status: 200, text: async () => JSON.stringify(meta[v]) } : { status: 404, text: async () => '' }
  }
  const notes = []; const errors = []
  const r = await openVsxLatest('a.b', fetcher, notes, errors, async () => new Uint8Array([1]))
  assert.equal(r.version, '0.3.0')
  delete meta['0.3.0'].files; meta['0.3.0'].preRelease = true
  assert.equal(await openVsxLatest('a.b', fetcher, notes, errors, async () => new Uint8Array([1])), null)
  assert.match(notes[0], /only pre-releases/)
})

test('CLI: options before the command, "--", vsix without files', () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url))
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', env: { ...process.env, HOME: mkdtempSync(join(tmpdir(), 'eea-h-')) } })
  const d = project('{ "recommendations": [] }')
  assert.equal(run('--json', 'recommended', d).status, 0)
  assert.equal(run('recommended', '--', d).status, 0)
  assert.equal(run('vsix').status, 2)
  assert.equal(run('recommended', project('{ "recommendations": 1 }')).status, 2)
})

test('recommendations: .code-workspace files too (in DIR, or DIR itself)', () => {
  const d = project('{ "recommendations": ["a.b"] }')
  writeFileSync(join(d, 'proj.code-workspace'), '{ "folders": [{ "path": "." }], // c\n "extensions": { "recommendations": ["c.d", "A.B"] } }')
  assert.deepEqual(recommendations(d), ['a.b', 'c.d'])
  assert.deepEqual(recommendations(join(d, 'proj.code-workspace')), ['c.d', 'a.b'])
  const only = mkdtempSync(join(tmpdir(), 'eea-ws-'))
  writeFileSync(join(only, 'x.code-workspace'), '{ "extensions": { "recommendations": "c.d" } }')
  assert.throws(() => recommendations(only), /not a list/)
  assert.equal(recommendations(mkdtempSync(join(tmpdir(), 'eea-none-'))), null)
})

test('publishedBy: releases published after the extension are left out (two days of slack); unknown times keep all', async () => {
  const { publishedBy } = await import('../dist/deep.js')
  const day = 24 * 3600 * 1000
  const times = new Map([['1.0.0', 0], ['1.1.0', 10 * day], ['1.2.0', 20 * day]])
  const ok = publishedBy(times, 11 * day)
  assert.deepEqual(['1.0.0', '1.1.0', '1.2.0', '9.9.9'].filter(ok), ['1.0.0', '1.1.0', '9.9.9'])
  assert.equal(publishedBy(times, 18 * day + 1)('1.2.0'), true)
  assert.equal(publishedBy(null, 0)('1.2.0'), true)
  assert.equal(publishedBy(times, null)('1.2.0'), true)
})
