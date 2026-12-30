import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'

import {
  WORKSPACE_CRATES,
  bumpVersion,
  checkConsistency,
  extractChangelogSection,
  groupCommitsForChangelog,
  parseSemver,
  prependChangelogSection,
  readWorkspaceVersion,
  updateCargoLockCrateVersions,
  updateWorkspaceVersion,
} from './release.mjs'

test('parseSemver and bumpVersion work for core workspace versions', () => {
  assert.equal(parseSemver('v0.1.0').raw, '0.1.0')
  assert.equal(bumpVersion('0.1.0', 'patch'), '0.1.1')
  assert.equal(bumpVersion('0.1.0', 'minor'), '0.2.0')
  assert.equal(bumpVersion('0.1.0', 'major'), '1.0.0')
  assert.throws(() => parseSemver('bad'))
})

test('updateWorkspaceVersion and updateCargoLockCrateVersions sync all 6 crates cleanly', () => {
  const cargoToml = `[workspace]\nmembers = ["crates/simmock-cli"]\n\n[workspace.package]\nversion = "0.1.0"\nedition = "2021"\n`
  const nextToml = updateWorkspaceVersion(cargoToml, '0.2.0')
  assert.equal(readWorkspaceVersion(nextToml), '0.2.0')

  const lockBlocks = WORKSPACE_CRATES.map((c) => `[[package]]\nname = "${c}"\nversion = "0.1.0"\n`).join('\n')
  const externalBlock = `\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`
  const nextLock = updateCargoLockCrateVersions(lockBlocks + externalBlock, '0.2.0')
  assert.ok(nextLock.includes('name = "serde"\nversion = "1.0.0"'))
  for (const c of WORKSPACE_CRATES) {
    assert.ok(nextLock.includes(`name = "${c}"\nversion = "0.2.0"`))
  }
})

test('checkConsistency validates Cargo.toml, Cargo.lock, tag, and CHANGELOG', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'simmock-core-rel-'))
  try {
    writeFileSync(path.join(dir, 'Cargo.toml'), `[workspace.package]\nversion = "0.1.0"\n`)
    writeFileSync(
      path.join(dir, 'Cargo.lock'),
      WORKSPACE_CRATES.map((c) => `[[package]]\nname = "${c}"\nversion = "0.1.0"\n`).join('\n'),
    )
    writeFileSync(path.join(dir, 'CHANGELOG.md'), '# Changelog\n\n## [0.1.0] - 2026-12-30\n\nInit.\n')
    assert.equal(checkConsistency(dir, 'v0.1.0').ok, true)
    assert.equal(checkConsistency(dir, 'v0.2.0').ok, false)

    const grouped = groupCommitsForChangelog(['feat(faker): add locale', 'chore(release): release v0.1.0'])
    assert.ok(grouped.includes('add locale'))
    const updated = prependChangelogSection('# Changelog\n\n## [0.1.0] - 2026-12-30\n\nInit.\n', '0.2.0', '2026-12-31', grouped)
    assert.ok(extractChangelogSection(updated, '0.2.0').includes('add locale'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
