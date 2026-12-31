// @rootweave/editor-extension-audit: the npm packages inside installed editor extensions, with versions and advisories.
// Not released yet; see README.md.
export { EDITOR_FOLDERS, environmentFolders, extensionsIn, installedExtensions, type Extension } from './discover.js'
export { shippedPackages, type ShippedPackage } from './shipped.js'
export { auditExtensions, auditVsix, refuted, type AuditOptions, type AuditResult, type ExtensionFinding, type ExtensionResult, type PossibleFinding } from './audit.js'
export { osvAdvisories, type Fetcher } from './osv.js'
export { readVsix, type VsixContents } from './vsix.js'
export { openVsxRemedy, type Remedy } from './remedy.js'
export { toCycloneDX } from './cyclonedx.js'
export { advisoryRanges, allReleases, checkVersion, nearby, nearbyReleases, releaseLine, searchCandidates, searchVersion, type VersionSearch, type Fingerprinting, type VersionCheck } from './deep.js'
export { openVsxLatest, recommendations, stripJsonc } from './recommended.js'
