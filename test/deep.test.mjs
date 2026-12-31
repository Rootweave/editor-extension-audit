import { test } from 'node:test'
import assert from 'node:assert/strict'
import { auditVsix, checkVersion, nearbyReleases, refuted } from '../dist/index.js'
import { appendToZip, EMPTY_ZIP } from '../dist/zip.js'

// Fingerprints stand-in: a "bundle" is a comma list of numbers; each release's prints are given below.
const prints = { '1.0.0': [1, 2, 3], '1.0.1': [1, 2, 3, 4], '1.1.0': [1, 2, 3, 4, 5, 6], '2.0.0': [9] }
const expand = (xs) => new Set(xs.flatMap((x) => Array.from({ length: 10 }, (_, k) => x * 100 + k)))
const fp = {
  fingerprints: (code) => expand(code.split(',').map(Number)),
  containment: (pkg, bundle) => { let m = 0; for (const h of pkg) if (bundle.has(h)) m++; return { share: m / pkg.size, matched: m, total: pkg.size } },
  packagePrints: () => async (_n, v) => (prints[v] ? { prints: expand(prints[v]) } : null),
  cachedBytes: () => async () => null
}
const printsOf = fp.packagePrints()
const registry = { status: 200, text: async () => JSON.stringify({ versions: { '0.9.0': {}, '1.0.0': {}, '1.0.1': {}, '1.1.0': {}, '1.2.0-beta.1': {}, '2.0.0': {} } }) }

test('nearby releases: same major line, stable only', async () => {
  const fetcher = async (url) => (url === 'https://registry.npmjs.org/pkg' ? registry : { status: 404, text: async () => '' })
  assert.deepEqual(await nearbyReleases('pkg', '1.0.1', fetcher), ['1.0.0', '1.0.1', '1.1.0'])
  assert.equal(await nearbyReleases('pkg', '3.0.0', fetcher), null)
  assert.equal(await nearbyReleases('other', '1.0.0', fetcher), null)
})

test('checkVersion: confirmed, closer, unknown', async () => {
  const rel = ['1.0.0', '1.0.1', '1.1.0']
  assert.deepEqual({ ...(await checkVersion('pkg', '1.0.1', rel, ['1,2,3,4'], fp, printsOf)), versions: undefined }, { result: 'confirmed', compared: 3, versions: undefined })
  assert.deepEqual({ ...(await checkVersion('pkg', '1.0.0', rel, ['1,2,3,4,5,6'], fp, printsOf)), versions: undefined }, { result: 'closer', closest: '1.1.0', compared: 3, versions: undefined })
  assert.equal((await checkVersion('pkg', '1.0.0', rel, ['1,7,8'], fp, printsOf)).result, 'unknown')
  assert.equal((await checkVersion('pkg', '1.0.0', rel, [], fp, printsOf)).result, 'unknown')
})

// An audit of one .vsix whose bundle holds `code`; the lockfile pins pkg@lockVersion; `vulns` per version.
const audit = async (code, lockVersion, vulns, failOn) => {
  const vsix = appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'p', name: 'e', version: '1.0.0', repository: 'https://github.com/p/e' })) },
    { name: 'extension/dist/x.js', data: Buffer.from(code) }
  ])
  const detection = {
    ...fp,
    packageFiles: () => new Map(),
    reachableFiles: (_m, f) => new Set(f.keys()),
    detectInlined: () => [{ name: 'pkg', version: null, evidence: [{ kind: 'bundler-comment', file: 'dist/x.js' }] }],
    lockAtRefs: async () => ({ ref: 'v1.0.0', file: 'package-lock.json', versions: new Map([['pkg', new Set([lockVersion])]]) })
  }
  const fetch = async (url, init) => {
    if (url === 'https://registry.npmjs.org/pkg') return registry
    if (url.endsWith('querybatch') && failOn !== undefined && JSON.parse(init.body).queries.some((q) => q.version === failOn)) return { status: 429, text: async () => '' }
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (q.version === undefined ? Object.values(vulns).flat() : vulns[q.version] ?? []).map((id) => ({ id })) })) }) }
    return { status: 404, text: async () => '' }
  }
  const result = await auditVsix([{ path: 'x.vsix', bytes: vsix }], { fetch, detection, remedy: false })
  return Object.assign(result.extensions[0], { incomplete: result.incomplete })
}

test('version check in the audit: refuted only when the closer release has no advisories; findings added for clean lockfile versions', async () => {
  // Lockfile 1.0.0 (GHSA-a), code 1.1.0 (no advisories): refuted.
  let e = await audit('1,2,3,4,5,6', '1.0.0', { '1.0.0': ['GHSA-a'] })
  assert.equal(e.findings.length, 1)
  assert.deepEqual(e.findings[0].versionCheck, { result: 'closer', lockfileVersion: '1.0.0', compared: 3, closest: '1.1.0', closestAdvisories: [] })
  assert.equal(refuted(e.findings[0]), true)
  assert.equal(e.findings[0].refuted, true)
  // Code 1.1.0 has another advisory: not refuted.
  e = await audit('1,2,3,4,5,6', '1.0.0', { '1.0.0': ['GHSA-a'], '1.1.0': ['GHSA-b'] })
  assert.deepEqual(e.findings[0].versionCheck.closestAdvisories, ['GHSA-b'])
  assert.equal(refuted(e.findings[0]), false)
  // The finding is about the release the code matches.
  assert.deepEqual([e.findings[0].version, e.findings[0].advisories, e.findings[0].versionCheck.lockfileVersion], ['1.1.0', ['GHSA-b'], '1.0.0'])
  // Lockfile 1.1.0 (clean), code 1.0.0 (GHSA-a): a finding for 1.0.0.
  e = await audit('1,2,3', '1.1.0', { '1.0.0': ['GHSA-a'] })
  assert.deepEqual(e.findings.map((f) => [f.package, f.version, f.advisories, f.recognizedBy.includes('fingerprints'), f.versionCheck.lockfileVersion]), [['pkg', '1.0.0', ['GHSA-a'], true, '1.1.0']])
  // Clean, and its neighbours clean: not checked, no finding.
  e = await audit('1,2,3', '1.1.0', {})
  assert.deepEqual(e.findings, [])
})

test('CycloneDX: refuted findings left out, candidate-set packages listed with the advisories all candidates share', async () => {
  const { toCycloneDX } = await import('../dist/index.js')
  const extension = { id: 'p.e', publisher: 'p', name: 'e', version: '1.0.0', path: '/x', editor: 'vscode' }
  const result = {
    extensions: [{
      extension,
      shipped: 0,
      inlined: [
        { name: 'cross-spawn', version: '7.0.6', how: ['bundler-comment', 'upstream-lockfile'], files: ['dist/x.js'] },
        { name: 'semver', version: null, candidates: ['5.7.1', '7.5.1'], how: ['upstream-lockfile'], files: ['dist/x.js'] }
      ],
      findings: [{ package: 'cross-spawn', version: '7.0.6', how: 'inlined', path: 'dist/x.js', advisories: ['GHSA-c'], recognizedBy: ['upstream-lockfile'], versionCheck: { result: 'closer', lockfileVersion: '7.0.6', closest: '7.1.2', closestAdvisories: [], compared: 9 } }],
      possible: [{ package: 'semver', candidates: ['5.7.1', '7.5.1'], how: 'inlined', path: 'dist/x.js', advisories: ['GHSA-s'] }]
    }],
    warnings: [],
    notes: [],
    incomplete: false,
    inlinedDetection: true
  }
  const bom = toCycloneDX(result, new Map(), '0.0.0')
  const nested = bom.components[0].components
  assert.deepEqual(nested.map((c) => [c.name, c.version ?? null]), [['cross-spawn', '7.0.6'], ['semver', null]])
  assert.deepEqual(bom.vulnerabilities.map((v) => [v.id, v.affects.map((a) => a.ref)]), [['GHSA-s', [nested[1]['bom-ref']]]])
})

test('checkVersion: the search extends while the best match is at the edge of the releases compared', async () => {
  // Releases 1.0.0 ... 1.0.19; release i has prints 0..i+2 (each adds code); the bundle holds release 2's code only.
  const line = Array.from({ length: 20 }, (_, i) => `1.0.${i}`)
  const ps = async (_n, v) => ({ prints: expand(Array.from({ length: Number(v.split('.')[2]) + 3 }, (_, k) => k)) })
  const c = await checkVersion('pkg', '1.0.15', line, ['0,1,2,3,4'], fp, ps)
  assert.equal(c.result, 'closer')
  assert.equal(c.closest, '1.0.2')
})

test('version check: the inlined list and CycloneDX follow the release the code matches', async () => {
  const { toCycloneDX } = await import('../dist/index.js')
  const e = await audit('1,2,3,4,5,6', '1.0.0', { '1.0.0': ['GHSA-a'], '1.1.0': ['GHSA-b'] })
  assert.deepEqual([e.inlined[0].version, e.inlined[0].lockfileVersion], ['1.1.0', '1.0.0'])
  assert.deepEqual(e.findings[0].recognizedBy, ['bundler-comment', 'upstream-lockfile', 'fingerprints'])
  const bom = toCycloneDX({ extensions: [e], warnings: [], notes: [], incomplete: false, inlinedDetection: true }, new Map(), '0.0.0')
  assert.deepEqual(bom.vulnerabilities.map((v) => [v.id, v.affects.length]), [['GHSA-b', 1]])
  assert.equal(bom.components[0].components[0].version, '1.1.0')
})

test('version check: a failed OSV lookup makes the result incomplete and keeps the lockfile version', async () => {
  // Lockfile 1.0.0 (affected), code 1.1.0; the batch with 1.1.0 fails.
  const e = await audit('1,2,3,4,5,6', '1.0.0', { '1.0.0': ['GHSA-a'] }, '1.1.0')
  assert.equal(e.incomplete, true)
  assert.equal(e.inlined[0].version, '1.0.0')
  assert.equal(e.findings[0].version, '1.0.0')
  assert.equal(e.findings[0].versionCheck.closestAdvisories, null)
})

test('--deep: candidates around advisory ranges; found only when every close release shares advisories', async () => {
  const { searchCandidates, searchVersion } = await import('../dist/index.js')
  const all = ['0.9.0', '1.0.0', '1.0.1', '1.0.2', '1.1.0', '2.0.0', '2.1.0']
  assert.deepEqual(searchCandidates(all, [{ type: 'SEMVER', events: [{ introduced: '1.0.1' }, { fixed: '1.1.0' }] }]), ['0.9.0', '1.0.0', '1.0.1', '1.0.2', '1.1.0', '2.1.0'])
  assert.deepEqual(searchCandidates(all, [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }]), ['0.9.0', '1.1.0', '2.1.0'])
  const adv = { '1.0.0': ['GHSA-a'], '1.0.1': ['GHSA-a'], '1.1.0': [] }
  // Bundle = 1.0.1's code (prints 1..4): 1.0.1 best, 1.1.0 clearly worse by share (whole), 1.0.0 as many matched...
  const s = await searchVersion('pkg', ['1.0.0', '1.0.1', '1.1.0'], ['1,2,3,4'], fp, printsOf, (v) => adv[v] ?? null)
  assert.equal(s.result, 'found')
  assert.equal(s.closest, '1.0.1')
  assert.deepEqual(s.advisories, ['GHSA-a'])
  // Bundle = 1.0.0's code: 1.0.0, 1.0.1 and 1.1.0 match as many; 1.1.0 is not affected -> mixed? 1.0.0 is whole (share 1)
  // and clearly better by share than 1.0.1 (0.75) and 1.1.0 (0.5): found, 1.0.0.
  const t = await searchVersion('pkg', ['1.0.0', '1.0.1', '1.1.0'], ['1,2,3'], fp, printsOf, (v) => adv[v] ?? null)
  assert.deepEqual([t.result, t.closest], ['found', '1.0.0'])
  // Unknown advisories for a close release: unknown.
  assert.equal((await searchVersion('pkg', ['1.0.0', '1.0.1'], ['1,2,3,4'], fp, printsOf, (v) => (v === '1.0.0' ? null : adv[v]))).result, 'found')
  assert.equal((await searchVersion('pkg', ['1.0.1'], ['7,8,9'], fp, printsOf, (v) => adv[v] ?? null)).result, 'unknown')
})

test('--deep in the audit: an unversioned inlined package found by its code becomes a finding listing close releases', async () => {
  const vsix = appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'p', name: 'e', version: '1.0.0' })) },
    { name: 'extension/dist/x.js', data: Buffer.from('1,2,3,4') }
  ])
  const detection = {
    ...fp,
    reachableFiles: (_m, f) => new Set(f.keys()),
    detectInlined: () => [{ name: 'pkg', version: null, evidence: [{ kind: 'sourcemap', file: 'dist/x.js.map' }] }],
    lockAtRefs: async () => null
  }
  const vulns = { '1.0.0': ['GHSA-a'], '1.0.1': ['GHSA-a'] }
  const fetch = async (url, init) => {
    if (url === 'https://registry.npmjs.org/pkg') return registry
    if (url === 'https://api.osv.dev/v1/query') return { status: 200, text: async () => JSON.stringify({ vulns: [{ id: 'GHSA-a', affected: [{ package: { name: 'pkg', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.0' }] }] }] }] }) }
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (q.version === undefined ? ['GHSA-a'] : vulns[q.version] ?? []).map((id) => ({ id })) })) }) }
    return { status: 404, text: async () => '' }
  }
  const off = await auditVsix([{ path: 'x.vsix', bytes: vsix }], { fetch, detection, remedy: false })
  assert.deepEqual(off.extensions[0].findings, [])
  const on = await auditVsix([{ path: 'x.vsix', bytes: vsix }], { fetch, detection, remedy: false, deep: true })
  const f = on.extensions[0].findings[0]
  assert.deepEqual([f.package, f.version, f.advisories, f.versionSearch.result, f.versionSearch.close], ['pkg', '1.0.1', ['GHSA-a'], 'found', ['1.0.1']])
  assert.equal(on.extensions[0].inlined[0].version, '1.0.1')
  assert.equal(on.incomplete, false)
})

test('--deep: mixed across major lines is not resolved; publication dates are per audit run', async () => {
  // Releases 1.1.0 (GHSA-a) and 2.0.0 (clean) with identical code; the bundle holds that code.
  const same = new Set(Array.from({ length: 40 }, (_, k) => k))
  const fp2 = { fingerprints: () => same, containment: (p, b) => { let m = 0; for (const h of p) if (b.has(h)) m++; return { share: m / p.size, matched: m, total: p.size } }, packagePrints: () => async () => ({ prints: same }), cachedBytes: () => async () => null }
  const vsix = appendToZip(EMPTY_ZIP, [
    { name: 'extension/package.json', data: Buffer.from(JSON.stringify({ publisher: 'p', name: 'e', version: '1.0.0' })) },
    { name: 'extension/dist/x.js', data: Buffer.from('x') }
  ])
  const detection = { ...fp2, reachableFiles: (_m, f) => new Set(f.keys()), detectInlined: () => [{ name: 'pkg', version: null, evidence: [{ kind: 'sourcemap', file: 'dist/x.js.map' }] }], lockAtRefs: async () => null }
  const vulns = { '1.1.0': ['GHSA-a'] }
  const fetch = async (url, init) => {
    if (url === 'https://registry.npmjs.org/pkg') return { status: 200, text: async () => JSON.stringify({ versions: { '1.1.0': {}, '2.0.0': {} } }) }
    if (url === 'https://api.osv.dev/v1/query') return { status: 200, text: async () => JSON.stringify({ vulns: [{ id: 'GHSA-a', affected: [{ package: { name: 'pkg', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '2.0.0' }] }] }] }] }) }
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => ({ vulns: (q.version === undefined ? ['GHSA-a'] : vulns[q.version] ?? []).map((id) => ({ id })) })) }) }
    return { status: 404, text: async () => '' }
  }
  const r = await auditVsix([{ path: 'x.vsix', bytes: vsix }], { fetch, detection, remedy: false, deep: true })
  assert.deepEqual(r.extensions[0].findings, [])
  // Two audits with different Open VSX dates: the second is not given the first one's date.
  const asked = []
  const dated = (day) => async (url, init) => { if (url.startsWith('https://open-vsx.org/api/p/e/')) { asked.push(day); return { status: 200, text: async () => JSON.stringify({ timestamp: new Date(day * 86400000).toISOString() }) } } return fetch(url, init) }
  const lockDetection = { ...detection, lockAtRefs: async () => ({ ref: 'v1', file: 'package-lock.json', versions: new Map([['pkg', new Set(['1.1.0'])]]) }) }
  await auditVsix([{ path: 'x.vsix', bytes: vsix }], { fetch: dated(10), detection: lockDetection, remedy: false })
  await auditVsix([{ path: 'x.vsix', bytes: vsix }], { fetch: dated(150), detection: lockDetection, remedy: false })
  assert.deepEqual(asked, [10, 150])
})
