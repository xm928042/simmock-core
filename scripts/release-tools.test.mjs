import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'

import {
  WORKSPACE_CRATES,
  bumpVersion,
  checkConsistency,
  findPreviousReleaseTag,
  groupCommitsForReleaseNotes,
  nextCalverVersion,
  parseSemver,
  readWorkspaceVersion,
  updateCargoLockCrateVersions,
  updateWorkspaceVersion,
} from './release.mjs'

test('parseSemver, bumpVersion, and findPreviousReleaseTag work for core', () => {
  assert.equal(parseSemver('v0.1.0').raw, '0.1.0')
  assert.equal(bumpVersion('0.1.0', 'patch'), '0.1.1')
  assert.equal(bumpVersion('0.1.0', 'minor'), '0.2.0')
  assert.equal(bumpVersion('0.1.0', 'major'), '1.0.0')
  assert.throws(() => parseSemver('bad'))
  assert.equal(findPreviousReleaseTag(['v0.2.0', 'v0.1.0'], 'v0.2.0'), 'v0.1.0')
})

test('nextCalverVersion handles YYYY.M.N rollout, rollback guard, and forbids leading zeros', () => {
  const jan2 = new Date(2027, 0, 2)
  const feb1 = new Date(2027, 1, 1)
  const nextJan = new Date(2028, 0, 1)

  assert.equal(nextCalverVersion('0.1.0', jan2), '2027.1.1')
  assert.equal(bumpVersion('0.1.0', 'calver', jan2), '2027.1.1')
  assert.equal(bumpVersion('2027.1.1', 'next', jan2), '2027.1.2')
  assert.equal(nextCalverVersion('2027.1.9', feb1), '2027.2.1')
  assert.equal(nextCalverVersion('2027.12.3', nextJan), '2028.1.1')
  assert.equal(nextCalverVersion('2027.3.4', jan2), '2027.3.5')
  assert.throws(() => parseSemver('2027.01.02'))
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

test('checkConsistency passes without CHANGELOG.md and notes grouping drops release noise', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'simmock-core-rel-'))
  try {
    writeFileSync(path.join(dir, 'Cargo.toml'), `[workspace.package]\nversion = "0.1.0"\n`)
    writeFileSync(
      path.join(dir, 'Cargo.lock'),
      WORKSPACE_CRATES.map((c) => `[[package]]\nname = "${c}"\nversion = "0.1.0"\n`).join('\n'),
    )
    assert.equal(checkConsistency(dir, 'v0.1.0').ok, true)
    assert.equal(checkConsistency(dir, 'v0.2.0').ok, false)

    const grouped = groupCommitsForReleaseNotes(['feat(faker): add locale', 'chore(release): release v0.1.0'])
    assert.ok(grouped.includes('add locale'))
    assert.equal(grouped.includes('chore(release)'), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
