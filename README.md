# SimMock Core

[English](README.en.md) | 简体中文

**SimMock Core** 是 SimMock 全协议 API Mock、自动化场景编排与高性能压测平台的上游共享内核与算法真源，采用纯 Rust Workspace 构建，面向 `simmock-cli`、`mengdeck`（MengDeck，`xm928042/mengdeck`）与 `simmock-server` 提供统一、无分叉的执行语义。

---

## 核心特性与工程红线

- **零 JS 沙箱**：全线不使用 JS 引擎，请求前后置逻辑与断言统一使用原生 Rust 表达式（`minijinja` 沙箱）及可视化步骤编排。
- **全内存安全**：Workspace 强制 `#![forbid(unsafe_code)]`，禁止任何不安全 Rust 代码。
- **出站安全策略可注入（`OutboundPolicy`）**：内核层不硬编码网络放行规则，由宿主按需注入 `DesktopLocalPolicy`（本地回环/局域网联调）或 `ServerStrictPolicy`（防 SSRF / DNS Rebinding）。
- **零明文密钥落盘**：所有项目导出、同步报文、压测分发上下文与错误输出均剥离或脱敏凭据；敏感字段通过 `SecretProvider` 运行时按引用解析。
- **Golden Tests 契约锁定**：`golden_tests/` 收录 100+ 跨端黄金测试基线，约束 Faker、模板指令、内置函数、多协议匹配与统一契约模型的一致性。

---

## Workspace 结构

| 目录 / Crate | 职责说明 |
| :--- | :--- |
| `crates/simmock-faker` | 中文真实校验位生成器（身份证、统一社会信用代码、银行卡 Luhn、运营商号段等）与 12 种主流语种本地化数据内嵌引擎 |
| `crates/simmock-template` | 基于 `minijinja` 的沙箱模板求值、JSON AST 结构指令（`$set` / `$if` / `$then` / `$else` / `$switch` / `$raw` / `repeat()`）、内置函数、`BilingualError` 与 `OutboundPolicy` 抽象 |
| `crates/simmock-matcher` | 全协议动态路由与 Stub 匹配引擎（HTTP/GraphQL/SSE/WebSocket/gRPC）、`templatize` 模板逆向提取与 `schema_diff` |
| `crates/simmock-protocol` | 统一项目契约（`SimMockProjectEnvelope`）、双轨环境（`local`/`server`）、Canonical Hash 同步计划、OpenAPI/Postman/HAR 导入导出与 TypeScript 契约导出 |
| `crates/simmock-runner` | 全协议 Mock 服务与执行器（HTTP、GraphQL、SSE、WebSocket、gRPC、MySQL/PostgreSQL/SQLite/Redis）、三段式 `Scenario`（`setup`/`main`/`teardown`）、HDR Histogram 压测引擎与基于 HTTP/2 gRPC 的分布式 Worker（`GrpcRemoteWorker` / `GrpcRemoteWorkerServer`） |
| `crates/simmock-cli` | 独立命令行工具与轻量压测 Worker 进程（支持 `--stdio-ipc` 与 `--grpc-listen`） |
| `golden_tests/` | 跨端黄金测试夹具（`builtin_functions.json`、`faker_cn_and_locales.json`、`matcher_protocols.json`、`protocol_contracts.json`、`template_directives.json`） |
| `schemas/` | `simmock-project.schema.json` 与自动导出的 TypeScript 契约 `generated/contracts.ts` |

---

## `simmock-cli` 常用命令

```bash
# 查看内核依赖拓扑
simmock-cli --info

# 校验工作区项目契约（--strict 启用严格校验）
simmock-cli validate ./mock --strict

# 启动本地全协议 Mock 服务（默认监听 127.0.0.1，--lan 允许局域网访问）
simmock-cli mock serve ./mock --port 8080

# 执行三段式自动化测试场景并输出 JUnit XML
simmock-cli run ./mock --scenario checkout-e2e --env local --junit report.xml

# 本地单机压测（非回环目标需显式传入 --confirm-target）
simmock-cli load ./mock --plan peak-load

# 启动分布式 HTTP/2 gRPC 压测 Worker 节点（可选 Bearer Token 鉴权）
SIMMOCK_WORKER_TOKEN=your-secret simmock-cli worker --grpc-listen 0.0.0.0:50051 --auth-token-env SIMMOCK_WORKER_TOKEN

# 使用控制器向多个远端 gRPC Worker 节点分发压测切片并无损归并 HDR 直方图
SIMMOCK_WORKER_TOKEN=your-secret simmock-cli load ./mock --plan peak-load \
  --remote-workers http://127.0.0.1:50051,http://127.0.0.1:50052 \
  --worker-token-env SIMMOCK_WORKER_TOKEN

# 桌面端本地隔离进程模式（NDJSON over stdio）
simmock-cli worker --stdio-ipc

# 导入导出与双轨环境同步
simmock-cli import postman ./collection.json -o ./mock
simmock-cli export ./mock openapi -o ./openapi.json
simmock-cli sync pull ./mock --server https://mock.example.internal --env-scope server
simmock-cli sync push ./mock --server https://mock.example.internal --env-scope local --conflict prefer-local
```

---

## 本地构建与验证

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
