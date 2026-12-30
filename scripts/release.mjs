#!/usr/bin/env node
/**
 * SimMock Core 统一版本控制与 CHANGELOG 生成工具（零外部依赖，Node 22+）。
 *
 * 版本真源：
 * - Cargo.toml (`[workspace.package].version`，6 个子 crate 通过 `version.workspace = true` 继承)
 * - Cargo.lock (同步 6 个内部 crate 版本号)
 * - CHANGELOG.md
 *
 * 用法：
 *   node scripts/release.mjs --check [--tag vX.Y.Z]
 *   node scripts/release.mjs <patch|minor|major|X.Y.Z> [--dry-run] [--push] [--no-tag] [--no-commit]
 */

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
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

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/

export function parseSemver(raw) {
  const clean = String(raw ?? '').trim().replace(/^v/, '')
  const m = SEMVER_RE.exec(clean)
  if (!m) {
    throw new Error(`非法 SemVer 版本号: "${raw}"`)
  }
  return {
    raw: clean,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ?? null,
  }
}

export function bumpVersion(current, target) {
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
  if (!/^version\s*=\s*"[^"]+"/m.test(section)) {
    throw new Error('Cargo.toml [workspace.package] 缺少 version 字段')
  }
  return (
    cargoToml.slice(0, secIdx) +
    section.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`) +
    cargoToml.slice(endIdx)
  )
}

export function readCargoLockCrateVersions(cargoLock) {
  const versions = {}
  const blocks = cargoLock.split(/(?=^\[\[package\]\])/m)
  for (const block of blocks) {
    const nm = /^name\s*=\s*"([^"]+)"/m.exec(block)
    if (!nm || !WORKSPACE_CRATES.includes(nm[1])) continue
    const vm = /^version\s*=\s*"([^"]+)"/m.exec(block)
    versions[nm[1]] = vm ? vm[1] : ''
  }
  return versions
}

export function updateCargoLockCrateVersions(cargoLock, nextVersion) {
  const found = new Set()
  const blocks = cargoLock.split(/(?=^\[\[package\]\])/m)
  const out = blocks.map((block) => {
    const nm = /^name\s*=\s*"([^"]+)"/m.exec(block)
    if (!nm || !WORKSPACE_CRATES.includes(nm[1])) return block
    if (/^source\s*=/m.test(block)) return block
    found.add(nm[1])
    return block.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`)
  })
  const missing = WORKSPACE_CRATES.filter((c) => !found.has(c))
  if (missing.length > 0) {
    throw new Error(`Cargo.lock 缺少内部 crate 记录: ${missing.join(', ')}`)
  }
  return out.join('')
}

export function hasChangelogSection(changelog, version) {
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return new RegExp(`^##\\s+\\[${escaped}\\]`, 'm').test(changelog)
}

export function extractChangelogSection(changelog, version) {
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const re = new RegExp(`^##\\s+\\[${escaped}\\][^\\n]*\\n([\\s\\S]*?)(?=^##\\s+\\[|(?![\\s\\S]))`, 'm')
  const m = re.exec(changelog)
  return m ? m[1].trim() : ''
}

export function groupCommitsForChangelog(commits) {
  const groups = { feat: [], fix: [], perf: [], security: [], docs: [], other: [] }
  for (const raw of commits) {
    const line = raw.trim()
    if (!line || line.includes('[skip ci]') || /^chore\(release\):/i.test(line)) continue
    const m = /^(feat|fix|perf|sec|security|docs|refactor|chore|test|ci)(?:\(([^)]+)\))?(!)?:\s*(.+)$/i.exec(line)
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
    if (items.length > 0) {
      sections.push(`### ${title}\n\n${items.map((item) => `- ${item}`).join('\n')}`)
    }
  }
  push('新增功能 / Features', groups.feat)
  push('问题修复 / Bug Fixes', groups.fix)
  push('安全加固 / Security', groups.security)
  push('性能优化 / Performance', groups.perf)
  push('文档更新 / Documentation', groups.docs)
  push('其他维护 / Maintenance', groups.other)
  return sections.length > 0 ? sections.join('\n\n') : '### 其他维护 / Maintenance\n\n- 常规版本维护与契约更新。'
}

export function prependChangelogSection(changelog, version, date, body) {
  if (hasChangelogSection(changelog, version)) return changelog
  const section = `## [${version}] - ${date}\n\n${body.trim()}\n`
  const firstIdx = changelog.search(/^##\s+\[/m)
  if (firstIdx >= 0) {
    return `${changelog.slice(0, firstIdx)}${section}\n${changelog.slice(firstIdx)}`
  }
  return `${changelog.trimEnd()}\n\n${section}`
}

export function checkConsistency(rootDir, expectedTag = null) {
  const cargoTomlPath = path.join(rootDir, 'Cargo.toml')
  const cargoLockPath = path.join(rootDir, 'Cargo.lock')
  const changelogPath = path.join(rootDir, 'CHANGELOG.md')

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
    if (cleanTag !== baseVersion) {
      errors.push(`发布标签 "${expectedTag}" 与 Cargo.toml 版本 "${baseVersion}" 不一致`)
    }
  }

  if (!existsSync(changelogPath)) {
    errors.push('缺少 CHANGELOG.md')
  } else if (!hasChangelogSection(readFileSync(changelogPath, 'utf8'), baseVersion)) {
    errors.push(`CHANGELOG.md 缺少 [${baseVersion}] 章节`)
  }

  return { ok: errors.length === 0, version: baseVersion, lockVersions, errors }
}

function collectCommitsSinceLastTag(rootDir) {
  let lastTag = ''
  try {
    lastTag = execFileSync('git', ['describe', '--tags', '--abbrev=0', '--match', 'v*'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
  } catch {
    lastTag = ''
  }
  const range = lastTag ? `${lastTag}..HEAD` : 'HEAD'
  try {
    return execFileSync('git', ['log', range, '--pretty=format:%s', '--no-merges'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .split('\n')
      .filter(Boolean)
  } catch {
    return []
  }
}

function parseArgs(argv) {
  const opts = {
    check: false,
    extractNotes: false,
    dryRun: false,
    push: false,
    noTag: false,
    noCommit: false,
    tag: null,
    version: null,
    date: null,
    out: null,
    target: null,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--check') opts.check = true
    else if (arg === '--extract-notes') opts.extractNotes = true
    else if (arg === '--dry-run') opts.dryRun = true
    else if (arg === '--push') opts.push = true
    else if (arg === '--no-tag') opts.noTag = true
    else if (arg === '--no-commit') opts.noCommit = true
    else if (arg === '--tag') opts.tag = argv[++i] ?? ''
    else if (arg === '--version') opts.version = argv[++i] ?? ''
    else if (arg === '--date') opts.date = argv[++i] ?? ''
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
    console.log(`OK: simmock-core 全部 6 个 crate 与 CHANGELOG 均已锁定至 ${res.version}`)
    return
  }

  if (opts.extractNotes) {
    const version = parseSemver(opts.version || readWorkspaceVersion(readFileSync(path.join(rootDir, 'Cargo.toml'), 'utf8'))).raw
    const changelog = existsSync(path.join(rootDir, 'CHANGELOG.md')) ? readFileSync(path.join(rootDir, 'CHANGELOG.md'), 'utf8') : ''
    const section = extractChangelogSection(changelog, version)
    const content = [
      `# SimMock Core v${version}`,
      '',
      section || `发布版本 \`v${version}\`。`,
      '',
      '## 下载 `simmock-cli` 二进制 / Downloads',
      '',
      '- Linux (`x64`): `simmock-cli-x86_64-unknown-linux-gnu.tar.gz`',
      '- macOS (`arm64`): `simmock-cli-aarch64-apple-darwin.tar.gz`',
      '- macOS (`x64`): `simmock-cli-x86_64-apple-darwin.tar.gz`',
      '- Windows (`x64`): `simmock-cli-x86_64-pc-windows-msvc.zip`',
      '- Checksums: `SHA256SUMS.txt`',
      '',
    ].join('\n')
    if (opts.out) writeFileSync(opts.out, content, 'utf8')
    else process.stdout.write(content)
    return
  }

  if (!opts.target) {
    console.error('请提供 --check、--extract-notes 或目标版本（patch | minor | major | X.Y.Z）')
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
  const changelogPath = path.join(rootDir, 'CHANGELOG.md')

  const curVersion = readWorkspaceVersion(readFileSync(cargoTomlPath, 'utf8'))
  const nextVersion = bumpVersion(curVersion, opts.target)
  const date = opts.date || new Date().toISOString().slice(0, 10)
  const commits = collectCommitsSinceLastTag(rootDir)
  const body = groupCommitsForChangelog(commits)

  if (opts.dryRun) {
    console.log(`[dry-run] 当前版本: ${curVersion} -> 目标版本: ${nextVersion} (${date})`)
    console.log(`[dry-run] 将生成 CHANGELOG.md 章节 (${commits.length} 条提交):\n`)
    console.log(`## [${nextVersion}] - ${date}\n\n${body}`)
    return
  }

  writeFileSync(cargoTomlPath, updateWorkspaceVersion(readFileSync(cargoTomlPath, 'utf8'), nextVersion), 'utf8')
  writeFileSync(cargoLockPath, updateCargoLockCrateVersions(readFileSync(cargoLockPath, 'utf8'), nextVersion), 'utf8')
  const curChangelog = existsSync(changelogPath) ? readFileSync(changelogPath, 'utf8') : '# Changelog\n'
  writeFileSync(changelogPath, prependChangelogSection(curChangelog, nextVersion, date, body), 'utf8')

  const check = checkConsistency(rootDir, `v${nextVersion}`)
  if (!check.ok) {
    console.error('写入后校验失败：')
    for (const e of check.errors) console.error(`  - ${e}`)
    process.exit(1)
  }

  const tag = `v${nextVersion}`
  if (!opts.noCommit) {
    execFileSync('git', ['add', 'Cargo.toml', 'Cargo.lock', 'CHANGELOG.md'], { cwd: rootDir, stdio: 'inherit' })
    execFileSync('git', ['commit', '-m', `chore(release): release ${tag}`], { cwd: rootDir, stdio: 'inherit' })
    if (!opts.noTag) {
      execFileSync('git', ['tag', '-a', tag, '-m', `Release SimMock Core ${tag}`], { cwd: rootDir, stdio: 'inherit' })
    }
    if (opts.push) {
      execFileSync('git', ['push', 'origin', 'HEAD'], { cwd: rootDir, stdio: 'inherit' })
      if (!opts.noTag) {
        execFileSync('git', ['push', 'origin', tag], { cwd: rootDir, stdio: 'inherit' })
      }
    }
  }
  console.log(`OK: 已完成 ${tag} 版本同步${opts.noCommit ? '（未提交）' : ''}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
