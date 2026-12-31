// Hand-check aid: 16 inlined findings evenly spread over the top-200 run (/tmp/eea-meas/top200.jsonl), re-audited with
// their evidence, and whether the version text occurs in the file named. Usage: node scripts/handcheck.mjs
import { readFileSync } from 'node:fs'
const eea = await import('../dist/index.js')
const ida = await import('../../inlined-dependency-audit/dist/index.js')
const rows = readFileSync('/tmp/eea-meas/top200.jsonl', 'utf8').split('\n').filter(Boolean).map(JSON.parse).filter((r) => !r.skipped && !r.error)
const all = rows.flatMap((r) => r.findingsInlined.map((f) => ({ id: r.id, version: r.version, f }))).sort((a, b) => (a.id + a.f < b.id + b.f ? -1 : 1))
const step = all.length / 16
const sample = Array.from({ length: 16 }, (_, k) => all[Math.floor(k * step)])
const byExt = new Map()
for (const s of sample) { if (!byExt.has(s.id)) byExt.set(s.id, []); byExt.get(s.id).push(s) }
for (const [id, ss] of byExt) {
  const file = `/tmp/eea-meas/data/${id}-${ss[0].version}.vsix`
  const bytes = new Uint8Array(readFileSync(file))
  const res = await eea.auditVsix([{ path: file, bytes }], { detection: ida, remedy: false })
  const contents = eea.readVsix(bytes, [], true)
  for (const s of ss) {
    const [pkg, ver] = [s.f.slice(0, s.f.lastIndexOf('@')), s.f.slice(s.f.lastIndexOf('@') + 1)]
    const f = res.extensions[0].findings.find((x) => x.package === pkg && x.version === ver && x.how === 'inlined')
    const code = contents.files.get((f?.path ?? '').replace(/\.map$/, '')) ?? contents.files.get(f?.path ?? '') ?? ''
    const verHits = code.split(ver).length - 1
    const nameHits = code.split(pkg).length - 1
    console.log(JSON.stringify({ id, finding: s.f, path: f?.path, how: f?.recognizedBy, check: f?.versionCheck?.result, closest: f?.versionCheck?.closest, verInFile: verHits, nameInFile: nameHits, adv: f?.advisories.slice(0, 3) }))
  }
}
