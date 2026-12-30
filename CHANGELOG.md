# Changelog

All notable changes to **SimMock Core** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### 新增功能 / Features

- **多语种 Faker 与中文真校验位（`simmock-faker`）**：内嵌中文身份证、统一社会信用代码、银行卡 Luhn 与运营商号段校验生成器，以及 12 主流语种本地化数据。
- **沙箱模板引擎（`simmock-template`）**：基于 `minijinja` 的安全求值器，扩展 `$set` / `$if` / `$then` / `$else` / `$switch` / `$raw` / `repeat()` JSON AST 指令、内置函数、`BilingualError` 与可注入 `OutboundPolicy`。
- **全协议动态匹配与逆向提取（`simmock-matcher`）**：覆盖 HTTP / GraphQL / SSE / WebSocket / gRPC 路由与 Stub 条件匹配，支持 `templatize` 与 `schema_diff`。
- **统一项目契约与导入导出（`simmock-protocol`）**：定义 `SimMockProjectEnvelope`、双轨环境、Canonical Hash 三路同步计划、分层密钥扫描、多格式导入导出（Postman / OpenAPI / cURL / HAR / `.proto` / `websocat`）与 TypeScript 契约导出。
- **全协议执行器、数据银行与分布式压测（`simmock-runner` & `simmock-cli`）**：支持五协议 Mock 服务与请求执行、MySQL / PostgreSQL / SQLite / Redis 连接器、三段式 `Scenario`、HDR Histogram 压测引擎，以及 `--stdio-ipc` 与 HTTP/2 gRPC 分布式 Worker。
- **跨端黄金契约锁定（`golden_tests/` & `schemas/`）**：收录 100+ 黄金测试夹具约束跨端一致性。

### 安全加固 / Security

- **全 Workspace `#![forbid(unsafe_code)]`**、**零 JS 沙箱** 与 **零明文密钥落盘**（通过 `SecretProvider` 按引用解析）。
