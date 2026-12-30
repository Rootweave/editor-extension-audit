// Top Open VSX extensions by downloads: npm packages they ship (extension/node_modules/*/package.json) and inline into
// their own bundles (inlined-dependency-audit's exact sources), with OSV advisories.
// Usage: node scripts/measure-openvsx.mjs N OUT.jsonl  (imports sibling checkouts of inlined-dependency-audit and
// inlined-dependency-advisories, built)
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { detectInlined, osvAdvisories } from '/workspace/inlined-dependency-audit/dist/index.js'
import { readZip } from '/workspace/inlined-dependency-advisories/dist/zip.js'

const [n, out] = process.argv.slice(2)
const done = new Set(existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l).id) : [])
const list = []
for (let off = 0; list.length < Number(n); off += 50) {
  const d = await (await fetch(`https://open-vsx.org/api/-/search?size=50&offset=${off}&sortBy=downloadCount&sortOrder=desc`)).json()
  if (!d.extensions?.length) break
  list.push(...d.extensions)
}
for (const x of list.slice(0, Number(n))) {
  const id = `${x.namespace}.${x.name}`
  if (done.has(id)) continue
  const rec = { id, version: x.version, downloads: x.downloadCount }
  try {
    // The universal package (platform-specific ones differ only in native binaries).
    const meta = await (await fetch(`https://open-vsx.org/api/${x.namespace}/${x.name}`)).json()
    const url = meta.files?.download
    if (!url) throw new Error('no download')
    const res = await fetch(url)
    const size = Number(res.headers.get('content-length') ?? 0)
    if (size > 120e6) { rec.skipped = `${Math.round(size / 1e6)} MB`; continue }
    const buf = new Uint8Array(await res.arrayBuffer())
    const files = new Map()
    const shipped = new Map()
    for (const { name, data } of readZip(buf)) {
      if (!name.startsWith('extension/')) continue
      const rel = name.slice('extension/'.length)
      const nm = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)\/package\.json$/.exec(rel)
      if (nm) { try { const m = JSON.parse(Buffer.from(data).toString()); if (typeof m.version === 'string') shipped.set(`${m.name ?? nm[1]}@${m.version}`, { name: m.name ?? nm[1], version: m.version }) } catch {} continue }
      if (rel.includes('node_modules/')) continue
      if (/\.(c|m)?js(\.map)?$|^package\.json$/.test(rel)) files.set(rel, Buffer.from(data).toString('utf8'))
    }
    let manifest = { name: id }
    try { manifest = JSON.parse(files.get('package.json')) } catch {}
    const inlined = detectInlined({ name: manifest.name }, files).filter((i) => i.version)
    rec.shipped = shipped.size
    rec.inlinedVersioned = inlined.length
    rec.inlinedAll = detectInlined({ name: manifest.name }, files).length
    const pairs = [...shipped.values(), ...inlined.map((i) => ({ name: i.name, version: i.version }))]
    const errors = []
    const adv = await osvAdvisories(pairs, fetch, errors)
    rec.vulnShipped = [...shipped.values()].filter((p) => (adv.get(`${p.name}@${p.version}`) ?? []).length).map((p) => `${p.name}@${p.version}`)
    rec.vulnInlined = inlined.filter((i) => (adv.get(`${i.name}@${i.version}`) ?? []).length).map((i) => `${i.name}@${i.version}`)
    if (errors.length) rec.errors = errors
  } catch (e) { rec.error = String(e?.message ?? e).slice(0, 150) }
  finally { appendFileSync(out, JSON.stringify(rec) + '\n') }
}
