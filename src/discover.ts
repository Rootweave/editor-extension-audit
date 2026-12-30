// Installed editor extensions: the extension folders of VS Code and its forks (also their remote servers), each
// subfolder with a package.json naming publisher, name and version. Folders the editor marked obsolete (".obsolete",
// left until the next restart after an update or uninstall) are skipped.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export interface Extension {
  /** publisher.name, lowercased as the editors compare them. */
  id: string
  publisher: string
  name: string
  version: string
  /** The folder holding the extension's files. */
  path: string
  /** Which editor's folder it was found in (see EDITOR_FOLDERS). */
  editor: string
}

/** Extension folders by editor, relative to the home directory (the same on Linux, macOS and Windows). */
export const EDITOR_FOLDERS: Array<[string, string]> = [
  ['vscode', '.vscode/extensions'],
  ['vscode-insiders', '.vscode-insiders/extensions'],
  ['cursor', '.cursor/extensions'],
  ['windsurf', '.windsurf/extensions'],
  ['vscodium', '.vscode-oss/extensions'],
  ['vscode-server', '.vscode-server/extensions'],
  ['cursor-server', '.cursor-server/extensions'],
  ['windsurf-server', '.windsurf-server/extensions'],
  ['code-server', '.local/share/code-server/extensions']
]

const readJson = (file: string): unknown => { try { return JSON.parse(readFileSync(file, 'utf8')) } catch { return undefined } }

/** The extensions in one extension folder (editor: a label for the results). */
export function extensionsIn (folder: string, editor: string, warnings: string[] = []): Extension[] {
  let entries: string[]
  try { entries = readdirSync(folder) } catch { return [] }
  const obsolete = readJson(join(folder, '.obsolete'))
  const skip = new Set(typeof obsolete === 'object' && obsolete !== null ? Object.keys(obsolete) : [])
  const out: Extension[] = []
  for (const entry of entries.sort()) {
    if (entry.startsWith('.') || skip.has(entry)) continue
    const path = join(folder, entry)
    try { if (!statSync(path).isDirectory()) continue } catch { continue }
    const manifest = readJson(join(path, 'package.json')) as { publisher?: unknown, name?: unknown, version?: unknown } | undefined
    if (manifest === undefined) { warnings.push(`${path}: no readable package.json`); continue }
    const { publisher, name, version } = manifest
    if (typeof publisher !== 'string' || typeof name !== 'string' || typeof version !== 'string') { warnings.push(`${path}: package.json without publisher, name or version`); continue }
    out.push({ id: `${publisher}.${name}`.toLowerCase(), publisher, name, version, path, editor })
  }
  return out
}

/** The extensions of every editor found under `home` (default: the user's home directory). */
export function installedExtensions (home: string = homedir(), warnings: string[] = []): Extension[] {
  return EDITOR_FOLDERS.flatMap(([editor, rel]) => extensionsIn(join(home, rel), editor, warnings))
}
