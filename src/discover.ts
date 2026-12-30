// Installed editor extensions: the extension folders of VS Code and its forks (also their remote servers), each
// subfolder with a package.json naming publisher, name and version. Folders the editor marked obsolete (".obsolete",
// left until the next restart after an update or uninstall) are skipped.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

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
  /** The build's platform ("linux-x64", ...; from the editor's __metadata), if not universal. */
  targetPlatform?: string
  /** Installed as a pre-release (the editor's __metadata). */
  preRelease?: boolean
}

/** Extension folders by editor, relative to the home directory (the same on Linux, macOS and Windows). */
export const EDITOR_FOLDERS: Array<[string, string]> = [
  ['vscode', '.vscode/extensions'],
  ['vscode-insiders', '.vscode-insiders/extensions'],
  ['cursor', '.cursor/extensions'],
  ['windsurf', '.windsurf/extensions'],
  ['vscodium', '.vscode-oss/extensions'],
  ['vscode-server', '.vscode-server/extensions'],
  ['vscode-server-insiders', '.vscode-server-insiders/extensions'],
  ['vscode-remote', '.vscode-remote/extensions'],
  ['vscodium-server', '.vscodium-server/extensions'],
  ['cursor-server', '.cursor-server/extensions'],
  ['windsurf-server', '.windsurf-server/extensions'],
  ['code-server', '.local/share/code-server/extensions'],
  // dataFolderName / serverDataFolderName from the forks' product.json (checked 2026-12-30).
  ['positron', '.positron/extensions'],
  ['positron-server', '.positron-server/extensions'],
  ['openvscode-server', '.openvscode-server/extensions']
]

const readJson = (file: string): unknown => { try { return JSON.parse(readFileSync(file, 'utf8')) } catch { return undefined } }
const readJsonBom = (file: string): unknown => { try { const t = readFileSync(file, 'utf8'); return JSON.parse(t.charCodeAt(0) === 0xfeff ? t.slice(1) : t) } catch { return undefined } }

/** The extensions in one extension folder (editor: a label for the results). */
export function extensionsIn (folder: string, editor: string, warnings: string[] = []): Extension[] {
  let entries: string[]
  try { entries = readdirSync(folder) } catch { return [] }
  // ".obsolete": keys are folder names (VS Code writes them lowercased); compared without case, also against the
  // manifest's publisher.name-version.
  const obsolete = readJson(join(folder, '.obsolete'))
  const skip = new Set(typeof obsolete === 'object' && obsolete !== null ? Object.keys(obsolete).map((k) => k.toLowerCase()) : [])
  // "extensions.json" (VS Code 1.74+): the installed extensions and their folders; other folders are leftovers.
  const listed = readJson(join(folder, 'extensions.json'))
  const installed = Array.isArray(listed)
    ? new Set(listed.map((x: { relativeLocation?: unknown }) => (typeof x?.relativeLocation === 'string' ? x.relativeLocation.toLowerCase() : '')).filter(Boolean))
    : null
  const out: Extension[] = []
  for (const entry of entries.sort()) {
    if (entry.startsWith('.') || skip.has(entry.toLowerCase())) continue
    if (installed !== null && installed.size > 0 && !installed.has(entry.toLowerCase())) continue
    const path = join(folder, entry)
    try { if (!statSync(path).isDirectory()) continue } catch { continue }
    const manifest = readJsonBom(join(path, 'package.json')) as { publisher?: unknown, name?: unknown, version?: unknown, __metadata?: { targetPlatform?: unknown, isPreReleaseVersion?: unknown } } | undefined
    if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) { warnings.push(`${path}: no readable package.json`); continue }
    const { publisher, name, version } = manifest
    if (typeof publisher !== 'string' || typeof name !== 'string' || typeof version !== 'string') { warnings.push(`${path}: package.json without publisher, name or version`); continue }
    if (skip.has(`${publisher}.${name}-${version}`.toLowerCase())) continue
    const meta = manifest.__metadata
    const targetPlatform = typeof meta?.targetPlatform === 'string' && meta.targetPlatform !== 'universal' && meta.targetPlatform !== 'undefined' ? meta.targetPlatform : undefined
    out.push({ id: `${publisher}.${name}`.toLowerCase(), publisher, name, version, path, editor, ...(targetPlatform !== undefined ? { targetPlatform } : {}), ...(meta?.isPreReleaseVersion === true ? { preRelease: true } : {}) })
  }
  return out
}

/**
 * The extension folders VS Code and its forks read from the environment, as VS Code does (after its --extensions-dir
 * flag): VSCODE_EXTENSIONS, else VSCODE_PORTABLE/extensions (portable installs set VSCODE_PORTABLE).
 */
export function environmentFolders (env: Record<string, string | undefined>): Array<[string, string]> {
  if (env.VSCODE_EXTENSIONS !== undefined && env.VSCODE_EXTENSIONS !== '') return [['VSCODE_EXTENSIONS', env.VSCODE_EXTENSIONS]]
  if (env.VSCODE_PORTABLE !== undefined && env.VSCODE_PORTABLE !== '') return [['portable', join(env.VSCODE_PORTABLE, 'extensions')]]
  return []
}

/**
 * The extensions of every editor found under `home` (default: the user's home directory), and in the folder that `env`
 * names (VSCODE_EXTENSIONS or VSCODE_PORTABLE; pass process.env to use the running environment's).
 */
export function installedExtensions (home: string = homedir(), warnings: string[] = [], env: Record<string, string | undefined> = {}): Extension[] {
  const folders: Array<[string, string]> = EDITOR_FOLDERS.map(([editor, rel]) => [editor, join(home, rel)])
  const seen = new Set(folders.map(([, f]) => resolve(f)))
  for (const [editor, f] of environmentFolders(env)) if (!seen.has(resolve(f))) { seen.add(resolve(f)); folders.push([editor, f]) }
  return folders.flatMap(([editor, f]) => extensionsIn(f, editor, warnings))
}
