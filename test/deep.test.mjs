import { test } from 'node:test'
import assert from 'node:assert/strict'
import { checkVersion, nearbyReleases, refuted } from '../dist/index.js'

// Fingerprints stand-in: a "bundle" is a list of numbers; a release's prints are given below.
const prints = { '1.0.0': [1, 2, 3], '1.0.1': [1, 2, 3, 4], '1.1.0': [1, 2, 3, 4, 5, 6], '2.0.0': [9] }
const expand = (xs) => new Set(xs.flatMap((x) => Array.from({ length: 10 }, (_, k) => x * 100 + k)))
const fp = {
  fingerprints: (code) => expand(code.split(',').map(Number)),
  containment: (pkg, bundle) => { let m = 0; for (const h of pkg) if (bundle.has(h)) m++; return { share: m / pkg.size, matched: m, total: pkg.size } }
}
const printsOf = async (_n, v) => (prints[v] ? { prints: expand(prints[v]) } : null)
const fetcher = async (url) => (url === 'https://registry.npmjs.org/pkg'
  ? { status: 200, text: async () => JSON.stringify({ versions: { '0.9.0': {}, '1.0.0': {}, '1.0.1': {}, '1.1.0': {}, '1.2.0-beta.1': {}, '2.0.0': {} } }) }
  : { status: 404, text: async () => '' })

test('nearby releases: same major line, stable only', async () => {
  assert.deepEqual(await nearbyReleases('pkg', '1.0.1', fetcher), ['1.0.0', '1.0.1', '1.1.0'])
  assert.equal(await nearbyReleases('pkg', '3.0.0', fetcher), null)
  assert.equal(await nearbyReleases('other', '1.0.0', fetcher), null)
})

test('version check: confirmed, a closer release (affected or not), unknown', async () => {
  const adv = { '1.1.0': [], '1.0.1': ['GHSA-a'] }
  const advisoriesOf = async (_n, v) => adv[v] ?? null
  // The bundle holds 1.0.1's code: confirmed.
  assert.deepEqual(await checkVersion('pkg', '1.0.1', ['1,2,3,4'], ['GHSA-a'], fp, printsOf, fetcher, advisoriesOf), { result: 'confirmed', compared: 3 })
  // The lockfile says 1.0.0, the code is 1.1.0's (not affected).
  const c = await checkVersion('pkg', '1.0.0', ['1,2,3,4,5,6'], ['GHSA-a'], fp, printsOf, fetcher, advisoriesOf)
  assert.deepEqual(c, { result: 'closer', closest: '1.1.0', closestAffected: false, compared: 3 })
  assert.equal(refuted({ versionCheck: c }), true)
  // The lockfile says 1.0.0, the code is 1.0.1's (affected too): not refuted.
  const d = await checkVersion('pkg', '1.0.0', ['1,2,3,4'], ['GHSA-a'], fp, printsOf, fetcher, advisoriesOf)
  assert.deepEqual(d, { result: 'closer', closest: '1.0.1', closestAffected: true, compared: 3 })
  assert.equal(refuted({ versionCheck: d }), false)
  // The package's code is hardly there: unknown.
  assert.equal((await checkVersion('pkg', '1.0.0', ['1,7,8'], ['GHSA-a'], fp, printsOf, fetcher, advisoriesOf)).result, 'unknown')
  assert.equal((await checkVersion('pkg', '1.0.0', [], ['GHSA-a'], fp, printsOf, fetcher, advisoriesOf)).result, 'unknown')
})
