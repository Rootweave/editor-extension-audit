#!/usr/bin/env node
// editor-extension-audit list [--home DIR] [--json]: the installed extensions (first slice; the audit follows).
import { installedExtensions } from './index.js'

const argv = process.argv.slice(2)
const i = argv.indexOf('--home')
const home = i >= 0 ? argv[i + 1] : undefined
const warnings: string[] = []
const found = installedExtensions(home, warnings)
for (const w of warnings) console.error(`warning: ${w}`)
if (argv.includes('--json')) console.log(JSON.stringify(found, null, 1))
else for (const e of found) console.log(`${e.editor}\t${e.id}@${e.version}\t${e.path}`)
