// Lockfile coverage: the extensions of the Open VSX top-200 measurement whose inlined packages include some without a
// version; each .vsix is audited with this tool (auditVsix, inlined-dependency-audit's detection from a sibling checkout,
// built). Usage: node scripts/measure-lockfile.mjs OUT.jsonl (downloads .vsix files to /tmp/eea-meas/data)
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
const eea = await import('../dist/index.js')
const ida = await import('../../inlined-dependency-audit/dist/index.js')
const rows = readFileSync(new URL('../docs/measurements/openvsx-top200-inlined-2026-12-30.jsonl', import.meta.url), 'utf8').split('\n').filter(Boolean).map(JSON.parse).filter((r) => r.inlinedAll > r.inlinedVersioned)
const out = process.argv[2]
mkdirSync('/tmp/eea-meas/data', { recursive: true })
writeFileSync(out, '')
for (const r of rows) {
  const [ns, n] = r.id.split('.')
  const file = `/tmp/eea-meas/data/${r.id}-${r.version}.vsix`
  try {
    if (!existsSync(file)) {
      const meta = await (await fetch(`https://open-vsx.org/api/${ns}/${n}/${r.version}`)).json()
      const res = await fetch(meta.files.download)
      writeFileSync(file, Buffer.from(await res.arrayBuffer()))
    }
    const res = await eea.auditVsix([{ path: file, bytes: new Uint8Array(readFileSync(file)) }], { detection: ida, remedy: false })
    const e = res.extensions[0]
    const inl = e?.inlined ?? []
    appendFileSync(out, JSON.stringify({ id: r.id, version: r.version, inlined: inl.length, exact: inl.filter((i) => i.version).length, fromLock: inl.filter((i) => i.how.includes('upstream-lockfile') && i.version).length, candidates: inl.filter((i) => i.candidates).length, unknown: inl.filter((i) => !i.version && !i.candidates).length, findings: e?.findings.length ?? 0, checks: (e?.findings ?? []).filter((f) => f.versionCheck).map((f) => ({ package: f.package, version: f.version, ...f.versionCheck })), possible: e?.possible?.length ?? 0, notes: res.notes, warnings: res.warnings.slice(0, 3) }) + '\n')
  } catch (err) { appendFileSync(out, JSON.stringify({ id: r.id, error: String(err) }) + '\n') }
}
console.log('done')
