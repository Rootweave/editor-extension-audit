import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openVsxLatest, recommendations, stripJsonc } from '../dist/index.js'

test('stripJsonc: comments and trailing commas, strings untouched', () => {
  const t = '{\n // a "comment"\n "a": "x // not a comment /* nor this */", /* b */ "b": [1, 2,],\n "c": "q\\"//",\n}'
  assert.deepEqual(JSON.parse(stripJsonc(t)), { a: 'x // not a comment /* nor this */', b: [1, 2], c: 'q"//' })
})

test('recommendations: valid ids, lowercased, deduplicated; missing file -> null', () => {
  const dir = mkdtempSync(join(tmpdir(), 'eea-rec-'))
  assert.equal(recommendations(dir), null)
  mkdirSync(join(dir, '.vscode'))
  writeFileSync(join(dir, '.vscode', 'extensions.json'), '﻿{ // c\n "recommendations": ["Pub.Ext", "pub.ext", "bad id", 3, "a.b-c.d",], "unwantedRecommendations": ["x.y"] }')
  const warnings = []
  assert.deepEqual(recommendations(dir, warnings), ['pub.ext', 'a.b-c.d'])
  assert.equal(warnings.length, 2)
})

test('openVsxLatest: not on Open VSX is a note; failures are errors', async () => {
  const notes = []; const errors = []
  assert.equal(await openVsxLatest('ms.remote', async () => ({ status: 404, text: async () => '' }), notes, errors), null)
  assert.equal(await openVsxLatest('a.b', async () => ({ status: 503, text: async () => '' }), notes, errors), null)
  assert.equal(await openVsxLatest('a.c', async () => ({ status: 200, text: async () => JSON.stringify({ version: '1.0.0', files: { download: 'https://evil.example/x.vsix' } }) }), notes, errors), null)
  const ok = await openVsxLatest('a.d', async () => ({ status: 200, text: async () => JSON.stringify({ version: '1.0.0', files: { download: 'https://open-vsx.org/api/a/d/1.0.0/file/a.d-1.0.0.vsix' } }) }), notes, errors, async () => new Uint8Array([1]))
  assert.deepEqual([notes.length, errors.length, ok.version], [1, 2, '1.0.0'])
})
