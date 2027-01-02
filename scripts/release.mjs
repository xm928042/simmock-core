#!/usr/bin/env node
/**
 * SimMock Core 统一版本控制与基于 Git 提交历史的 Release 说明生成工具（零外部依赖，Node 22+）。
 *
 * 版本真源（不依赖入库 CHANGELOG.md）：
 * - Cargo.toml (`[workspace.package].version`)
 * - Cargo.lock (同步 6 个内部 crate 版本号)
 *
 * 用法：
 *   node scripts/release.mjs --check [--tag vX.Y.Z]
 *   node scripts/release.mjs --generate-notes [--version X.Y.Z] [--tag vX.Y.Z] [--out release-notes.md]
 *   node scripts/release.mjs <calver|patch|minor|major|X.Y.Z> [--dry-run] [--push] [--no-tag] [--no-commit]
 */

import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const WORKSPACE_CRATES = [
  'simmock-faker',
  'simmock-template',
  'simmock-matcher',
  'simmock-protocol',
  'simmock-runner',
  'simmock-cli',
]

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/

export function parseSemver(raw) {
  const clean = String(raw ?? '').trim().replace(/^v/, '')
  const m = SEMVER_RE.exec(clean)
  if (!m) throw new Error(`非法 SemVer 版本号: "${raw}"`)
  return { raw: clean, major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), prerelease: m[4] ?? null }
}

export function nextCalverVersion(current, now = new Date()) {
  const cur = parseSemver(current)
  const year = now.getFullYear()
  const month = now.getMonth() + 1
  if (cur.major === year && cur.minor === month) {
    return `${year}.${month}.${cur.patch + 1}`
  }
  if (cur.major < year || (cur.major === year && cur.minor < month)) {
    return `${year}.${month}.1`
  }
  return `${cur.major}.${cur.minor}.${cur.patch + 1}`
}

export function bumpVersion(current, target, now = new Date()) {
  if (target === 'calver' || target === 'next') return nextCalverVersion(current, now)
  const cur = parseSemver(current)
  if (target === 'patch') return `${cur.major}.${cur.minor}.${cur.patch + 1}`
  if (target === 'minor') return `${cur.major}.${cur.minor + 1}.0`
  if (target === 'major') return `${cur.major + 1}.0.0`
  return parseSemver(target).raw
}

export function readWorkspaceVersion(cargoToml) {
  const secIdx = cargoToml.indexOf('[workspace.package]')
  if (secIdx < 0) return null
  const nextSec = cargoToml.indexOf('\n[', secIdx + '[workspace.package]'.length)
  const section = cargoToml.slice(secIdx, nextSec < 0 ? cargoToml.length : nextSec)
  const m = /^version\s*=\s*"([^"]+)"/m.exec(section)
  return m ? m[1] : null
}

export function updateWorkspaceVersion(cargoToml, nextVersion) {
  const secIdx = cargoToml.indexOf('[workspace.package]')
  if (secIdx < 0) throw new Error('Cargo.toml 缺少 [workspace.package] 段')
  const nextSec = cargoToml.indexOf('\n[', secIdx + '[workspace.package]'.length)
  const endIdx = nextSec < 0 ? cargoToml.length : nextSec
  const section = cargoToml.slice(secIdx, endIdx)
  if (!/^version\s*=\s*"[^"]+"/m.test(section)) throw new Error('Cargo.toml [workspace.package] 缺少 version 字段')
  return cargoToml.slice(0, secIdx) + section.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`) + cargoToml.slice(endIdx)
}

export function readCargoLockCrateVersions(cargoLock) {
  const versions = {}
  for (const block of cargoLock.split(/(?=^\[\[package\]\])/m)) {
    const nm = /^name\s*=\s*"([^"]+)"/m.exec(block)
    if (!nm || !WORKSPACE_CRATES.includes(nm[1])) continue
    const vm = /^version\s*=\s*"([^"]+)"/m.exec(block)
    versions[nm[1]] = vm ? vm[1] : ''
  }
  return versions
}

export function updateCargoLockCrateVersions(cargoLock, nextVersion) {
  const found = new Set()
  const out = cargoLock.split(/(?=^\[\[package\]\])/m).map((block) => {
    const nm = /^name\s*=\s*"([^"]+)"/m.exec(block)
    if (!nm || !WORKSPACE_CRATES.includes(nm[1]) || /^source\s*=/m.test(block)) return block
    found.add(nm[1])
    return block.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`)
  })
  const missing = WORKSPACE_CRATES.filter((c) => !found.has(c))
  if (missing.length > 0) throw new Error(`Cargo.lock 缺少内部 crate 记录: ${missing.join(', ')}`)
  return out.join('')
}

export function findPreviousReleaseTag(tags, currentTag = '') {
  const cur = String(currentTag ?? '').trim()
  for (const raw of tags) {
    const tag = String(raw ?? '').trim()
    if (!tag || !tag.startsWith('v')) continue
    if (cur && tag === cur) continue
    return tag
  }
  return null
}

export function collectCommitsForRelease(rootDir, currentTag = '') {
  let prevTag = null
  try {
    const rawTags = execFileSync('git', ['tag', '--list', 'v*', '--sort=-v:refname'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    prevTag = findPreviousReleaseTag(rawTags.split('\n'), currentTag)
  } catch {
    prevTag = null
  }
  try {
    const args = prevTag
      ? ['log', `${prevTag}..HEAD`, '--pretty=format:%s', '--no-merges']
      : ['log', '-n', '50', '--pretty=format:%s', '--no-merges']
    const out = execFileSync('git', args, { cwd: rootDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
    return { prevTag, commits: out.split('\n').map((s) => s.trim()).filter(Boolean) }
  } catch {
    return { prevTag, commits: [] }
  }
}

export function groupCommitsForReleaseNotes(commits) {
  const groups = { feat: [], fix: [], perf: [], security: [], docs: [], other: [] }
  for (const raw of commits) {
    const line = String(raw ?? '').trim()
    if (!line || line.includes('[skip ci]') || /^chore\(release\):/i.test(line)) continue
    const m = /^(feat|fix|perf|sec|security|docs|refactor|chore|test|ci|build)(?:\(([^)]+)\))?(!)?:\s*(.+)$/i.exec(line)
    if (!m) {
      groups.other.push(line)
      continue
    }
    const kind = m[1].toLowerCase()
    const scope = m[2] ? `**${m[2]}**: ` : ''
    const breaking = m[3] ? '[BREAKING] ' : ''
    const entry = `${breaking}${scope}${m[4].trim()}`
    if (kind === 'feat') groups.feat.push(entry)
    else if (kind === 'fix') groups.fix.push(entry)
    else if (kind === 'perf') groups.perf.push(entry)
    else if (kind === 'sec' || kind === 'security') groups.security.push(entry)
    else if (kind === 'docs') groups.docs.push(entry)
    else groups.other.push(`${kind}${m[2] ? `(${m[2]})` : ''}: ${m[4].trim()}`)
  }

  const sections = []
  const push = (title, items) => {
    if (items.length > 0) sections.push(`### ${title}\n\n${items.map((item) => `- ${item}`).join('\n')}`)
  }
  push('新增功能 / Features', groups.feat)
  push('问题修复 / Bug Fixes', groups.fix)
  push('安全加固 / Security', groups.security)
  push('性能优化 / Performance', groups.perf)
  push('文档更新 / Documentation', groups.docs)
  push('其他维护 / Maintenance', groups.other)
  return sections.length > 0 ? sections.join('\n\n') : '### 其他维护 / Maintenance\n\n- 常规版本维护与契约更新。'
}

export function checkConsistency(rootDir, expectedTag = null) {
  const cargoTomlPath = path.join(rootDir, 'Cargo.toml')
  const cargoLockPath = path.join(rootDir, 'Cargo.lock')
  const baseVersion = readWorkspaceVersion(readFileSync(cargoTomlPath, 'utf8')) ?? ''
  const errors = []
  try {
    parseSemver(baseVersion)
  } catch (err) {
    errors.push(err.message)
  }
  const lockVersions = readCargoLockCrateVersions(readFileSync(cargoLockPath, 'utf8'))
  for (const crateName of WORKSPACE_CRATES) {
    if (lockVersions[crateName] !== baseVersion) {
      errors.push(`Cargo.lock 中 ${crateName} 版本为 "${lockVersions[crateName] ?? ''}"，与 Cargo.toml ("${baseVersion}") 不一致`)
    }
  }
  if (expectedTag) {
    const cleanTag = expectedTag.trim().replace(/^v/, '')
    if (cleanTag !== baseVersion) errors.push(`发布标签 "${expectedTag}" 与 Cargo.toml 版本 "${baseVersion}" 不一致`)
  }
  return { ok: errors.length === 0, version: baseVersion, lockVersions, errors }
}

function parseArgs(argv) {
  const opts = { check: false, generateNotes: false, dryRun: false, push: false, noTag: false, noCommit: false, tag: null, version: null, out: null, target: null }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--check') opts.check = true
    else if (arg === '--generate-notes') opts.generateNotes = true
    else if (arg === '--dry-run') opts.dryRun = true
    else if (arg === '--push') opts.push = true
    else if (arg === '--no-tag') opts.noTag = true
    else if (arg === '--no-commit') opts.noCommit = true
    else if (arg === '--tag') opts.tag = argv[++i] ?? ''
    else if (arg === '--version') opts.version = argv[++i] ?? ''
    else if (arg === '--out') opts.out = argv[++i] ?? ''
    else if (!arg.startsWith('-') && !opts.target) opts.target = arg
    else throw new Error(`未知参数: ${arg}`)
  }
  return opts
}

function main() {
  const scriptDir = path.dirname(fileURLToPath(import.meta.url))
  const rootDir = path.resolve(scriptDir, '..')
  const opts = parseArgs(process.argv.slice(2))

  if (opts.check) {
    const res = checkConsistency(rootDir, opts.tag)
    if (!res.ok) {
      console.error('版本一致性校验失败：')
      for (const e of res.errors) console.error(`  - ${e}`)
      process.exit(1)
    }
    console.log(`OK: simmock-core 全部 6 个 crate 均已锁定至 ${res.version}`)
    return
  }

  if (opts.generateNotes) {
    const version = parseSemver(opts.version || readWorkspaceVersion(readFileSync(path.join(rootDir, 'Cargo.toml'), 'utf8'))).raw
    const tag = opts.tag || `v${version}`
    const { prevTag, commits } = collectCommitsForRelease(rootDir, tag)
    const section = groupCommitsForReleaseNotes(commits)
    const lines = [`# SimMock Core ${tag}`, '', section]
    if (prevTag) lines.push('', `**Full Changelog**: https://github.com/xm928042/simmock-core/compare/${prevTag}...${tag}`)
    lines.push(
      '',
      '## 下载 `simmock-cli` 二进制 / Downloads',
      '',
      '- Linux (`x64`): `simmock-cli-x86_64-unknown-linux-gnu.tar.gz`',
      '- macOS (`arm64`): `simmock-cli-aarch64-apple-darwin.tar.gz`',
      '- macOS (`x64`): `simmock-cli-x86_64-apple-darwin.tar.gz`',
      '- Windows (`x64`): `simmock-cli-x86_64-pc-windows-msvc.zip`',
      '- Checksums: `SHA256SUMS.txt`',
      '',
    )
    const content = lines.join('\n')
    if (opts.out) writeFileSync(opts.out, content, 'utf8')
    else process.stdout.write(content)
    return
  }

  if (!opts.target) {
    console.error('请提供 --check、--generate-notes 或目标版本（calver | patch | minor | major | X.Y.Z）')
    process.exit(1)
  }

  if (!opts.dryRun) {
    const dirty = execFileSync('git', ['status', '--porcelain'], { cwd: rootDir, encoding: 'utf8' }).trim()
    if (dirty) {
      console.error('工作区存在未提交改动，请先提交或使用 --dry-run 预览：\n' + dirty)
      process.exit(1)
    }
  }

  const cargoTomlPath = path.join(rootDir, 'Cargo.toml')
  const cargoLockPath = path.join(rootDir, 'Cargo.lock')
  const curVersion = readWorkspaceVersion(readFileSync(cargoTomlPath, 'utf8'))
  const nextVersion = bumpVersion(curVersion, opts.target)
  const tag = `v${nextVersion}`
  const { prevTag, commits } = collectCommitsForRelease(rootDir, tag)

  if (opts.dryRun) {
    console.log(`[dry-run] 当前版本: ${curVersion} -> 目标版本: ${nextVersion}（对比基线: ${prevTag ?? '最近 50 条提交'}）`)
    console.log(`[dry-run] Release 说明预览 (${commits.length} 条提交):\n`)
    console.log(groupCommitsForReleaseNotes(commits))
    return
  }

  writeFileSync(cargoTomlPath, updateWorkspaceVersion(readFileSync(cargoTomlPath, 'utf8'), nextVersion), 'utf8')
  writeFileSync(cargoLockPath, updateCargoLockCrateVersions(readFileSync(cargoLockPath, 'utf8'), nextVersion), 'utf8')

  const check = checkConsistency(rootDir, tag)
  if (!check.ok) {
    console.error('写入后校验失败：')
    for (const e of check.errors) console.error(`  - ${e}`)
    process.exit(1)
  }

  if (!opts.noCommit) {
    execFileSync('git', ['add', 'Cargo.toml', 'Cargo.lock'], { cwd: rootDir, stdio: 'inherit' })
    execFileSync('git', ['commit', '-m', `chore(release): release ${tag}`], { cwd: rootDir, stdio: 'inherit' })
    if (!opts.noTag) execFileSync('git', ['tag', '-a', tag, '-m', `Release SimMock Core ${tag}`], { cwd: rootDir, stdio: 'inherit' })
    if (opts.push) {
      execFileSync('git', ['push', 'origin', 'HEAD'], { cwd: rootDir, stdio: 'inherit' })
      if (!opts.noTag) execFileSync('git', ['push', 'origin', tag], { cwd: rootDir, stdio: 'inherit' })
    }
  }
  console.log(`OK: 已完成 ${tag} 版本同步${opts.noCommit ? '（未提交）' : ''}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
