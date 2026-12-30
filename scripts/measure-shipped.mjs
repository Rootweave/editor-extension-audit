// The most-downloaded Open VSX extensions: the npm packages their .vsix ships (all node_modules package roots), with
// OSV advisories, read with this package's readVsix. Usage: node scripts/measure-shipped.mjs N OUT.jsonl
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { osvAdvisories, readVsix } from '../dist/index.js'

const [n, out] = process.argv.slice(2)
const done = new Set(existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l).id) : [])
const list = []
for (let off = 0; list.length < Number(n); off += 50) {
  const d = await (await fetch(`https://open-vsx.org/api/-/search?size=50&offset=${off}&sortBy=downloadCount&sortOrder=desc`)).json()
  if (!d.extensions?.length) break
  list.push(...d.extensions)
}
let k = 0
await Promise.all(Array.from({ length: 4 }, async () => {
  while (k < Math.min(list.length, Number(n))) {
    const x = list[k++]
    const id = `${x.namespace}.${x.name}`
    if (done.has(id)) continue
    const rec = { id, version: x.version, downloads: x.downloadCount }
    try {
      const meta = await (await fetch(`https://open-vsx.org/api/${x.namespace}/${x.name}`)).json()
      const url = meta.files?.download
      if (!url) throw new Error('no download')
      const res = await fetch(url)
      if (Number(res.headers.get('content-length') ?? 0) > 150e6) { rec.skipped = 'large'; await res.body?.cancel() } else {
        const v = readVsix(new Uint8Array(await res.arrayBuffer()))
        rec.shipped = v.shipped.length
        rec.ownJsFiles = v.files.size
        const errors = []
        const adv = await osvAdvisories(v.shipped.map((p) => ({ name: p.name, version: p.version })), fetch, errors)
        rec.vulnerable = v.shipped.filter((p) => (adv.get(`${p.name}@${p.version}`) ?? []).length).map((p) => `${p.name}@${p.version}`)
        if (errors.length) rec.errors = errors
      }
    } catch (e) { rec.error = String(e?.message ?? e).slice(0, 150) }
    appendFileSync(out, JSON.stringify(rec) + '\n')
  }
}))
