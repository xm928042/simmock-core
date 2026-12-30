# SimMock Core — Agent Guide

> 默认使用简体中文回复。跨仓总纲见上级工作区 [AGENTS.md](../AGENTS.md)。

## 工程红线

- 全 Workspace 强制 `#![forbid(unsafe_code)]`，严禁引入 Tauri / UI / Axum / PostgreSQL 业务表依赖。
- 严禁删改或放宽 `golden_tests/` 既有断言；契约变更必须同步 `schemas/simmock-project.schema.json` 与 `schemas/generated/contracts.ts`。

## 版本控制与发布流程（推送 / 打包发布必遵）

1. **README 极简与更新日志分离**：
   - `README.md` / `README.en.md` 不写死版本号、发布日期或更新日志；**全部更新日志统一写入 `CHANGELOG.md`** 并由 Release 工作流自动发布至 GitHub Releases。
   - `simmock-cli` 归档产物统一采用无版本号固定命名（`simmock-cli-<target>.tar.gz` / `.zip`）。
2. **统一版本命令（严禁手工只改单个文件）**：
   - 6 个内部 crate 通过 `[workspace.package].version` 共享单一真源，由脚本同步 `Cargo.toml`、`Cargo.lock` 与 `CHANGELOG.md`：
     ```bash
     node scripts/release.mjs --check                # 校验一致性
     node scripts/release.mjs patch --dry-run        # 预览变更日志与新版本
     node scripts/release.mjs patch --push           # 同步清单 + 生成 CHANGELOG + 提交 + 打 tag + 推送
     ```
3. **跨仓拓扑发布顺序（必须先于下游消费端）**：
   - 修改 `simmock-core` 并通过全量验证后，先推送 `xm928042/simmock-core`（及按需打 tag 发版），记录最新 commit SHA。
   - 再通知或推进下游 `mengdeck`、`simmock-server` 更新其 `Cargo.toml` `rev` 与 `Cargo.lock`（下游必须脱离根目录 `.cargo/config.toml` `[patch]` 刷新并校验远端 `source`）。
4. **本地验证门禁**：
   ```bash
   cargo check --workspace --all-targets --locked
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   node scripts/release.mjs --check && node --test scripts/release-tools.test.mjs
   ```
