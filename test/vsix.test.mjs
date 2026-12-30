import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readVsix } from '../dist/index.js'
import { appendToZip, EMPTY_ZIP } from '../dist/zip.js'

const entry = (name, obj) => ({ name, data: Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj)) })

test('readVsix: manifest, shipped package roots (nested, scoped), own files; not an extension -> error', () => {
  const zip = appendToZip(EMPTY_ZIP, [
    entry('extension.vsixmanifest', '<x/>'),
    entry('extension/package.json', { publisher: 'ritwickdey', name: 'LiveServer', version: '5.7.10' }),
    entry('extension/node_modules/send/package.json', { name: 'send', version: '0.17.2' }),
    entry('extension/node_modules/send/lib/package.json', { type: 'module' }),
    entry('extension/node_modules/send/node_modules/ms/package.json', { name: 'ms', version: '2.1.1' }),
    entry('extension/node_modules/@s/x/package.json', { name: '@s/x', version: '1.0.0' }),
    entry('extension/out/extension.js', '// node_modules/ws/index.js\nvar a\n'),
    entry('extension/node_modules/send/index.js', 'x')
  ])
  const v = readVsix(zip)
  assert.deepEqual([v.publisher, v.name, v.version], ['ritwickdey', 'LiveServer', '5.7.10'])
  assert.deepEqual(v.shipped.map((p) => `${p.path}=${p.name}@${p.version}`), ['node_modules/@s/x=@s/x@1.0.0', 'node_modules/send=send@0.17.2', 'node_modules/send/node_modules/ms=ms@2.1.1'])
  assert.deepEqual([...v.files.keys()], ['out/extension.js'])
  assert.throws(() => readVsix(appendToZip(EMPTY_ZIP, [entry('a.txt', 'x')])), /not an extension/)
})
