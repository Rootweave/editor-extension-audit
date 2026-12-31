// The Open VSX top 200 of 2026-12-30 (same extensions and versions as openvsx-top200-*-2026-12-30.jsonl), audited with
// this tool (auditVsix: shipped and inlined packages, lockfile versions with the version check; no remedies).
// Usage: node scripts/measure-top.mjs OUT.jsonl [--deep] (sibling checkout of inlined-dependency-audit, built; .vsix files are
// kept in /tmp/eea-meas/data; files over 150 MB are skipped as before).
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
const eea = await import('../dist/index.js')
const ida = await import('../../inlined-dependency-audit/dist/index.js')
const rows = readFileSync(new URL('../docs/measurements/openvsx-top200-inlined-2026-12-30.jsonl', import.meta.url), 'utf8').split('\n').filter(Boolean).map(JSON.parse)
const out = process.argv[2]
mkdirSync('/tmp/eea-meas/data', { recursive: true })
writeFileSync(out, '')
for (const r of rows) {
  if (r.skipped) { appendFileSync(out, JSON.stringify({ id: r.id, version: r.version, skipped: r.skipped }) + '\n'); continue }
  const [ns, ...rest] = r.id.split('.')
  const n = rest.join('.')
  const file = `/tmp/eea-meas/data/${r.id}-${r.version}.vsix`
  try {
    if (!existsSync(file)) {
      const meta = await (await fetch(`https://open-vsx.org/api/${ns}/${n}/${r.version}`)).json()
      const res = await fetch(meta.files.download)
      writeFileSync(file, Buffer.from(await res.arrayBuffer()))
    }
    if (statSync(file).size > 150 * 1024 * 1024) { appendFileSync(out, JSON.stringify({ id: r.id, version: r.version, skipped: 'over 150 MB' }) + '\n'); continue }
    const res = await eea.auditVsix([{ path: file, bytes: new Uint8Array(readFileSync(file)) }], { detection: ida, remedy: false, deep: process.argv.includes('--deep') })
    const e = res.extensions[0]
    if (e === undefined) { appendFileSync(out, JSON.stringify({ id: r.id, version: r.version, error: res.warnings.slice(0, 2) }) + '\n'); continue }
    const counted = e.findings.filter((f) => !eea.refuted(f))
    appendFileSync(out, JSON.stringify({
      id: r.id,
      version: r.version,
      shipped: e.shipped,
      inlined: e.inlined?.length ?? 0,
      inlinedExact: e.inlined?.filter((i) => i.version).length ?? 0,
      findingsShipped: counted.filter((f) => f.how === 'shipped').map((f) => `${f.package}@${f.version}`),
      findingsInlined: counted.filter((f) => f.how === 'inlined').map((f) => `${f.package}@${f.version}`),
      refuted: e.findings.filter((f) => eea.refuted(f)).map((f) => `${f.package}@${f.version}`),
      possible: (e.possible ?? []).map((f) => `${f.package}@${f.candidates.join('|')}`),
      foundByDeep: counted.filter((f) => f.versionSearch !== undefined).map((f) => `${f.package}@${f.version}`),
      incomplete: res.incomplete
    }) + '\n')
  } catch (err) { appendFileSync(out, JSON.stringify({ id: r.id, version: r.version, error: String(err).slice(0, 200) }) + '\n') }
}
console.log('done')
