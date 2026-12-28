# SimMock Core

[简体中文](README.md) | English

**SimMock Core** is the upstream shared Rust kernel and canonical specification for the SimMock multi-protocol API mocking, scenario orchestration, and load testing platform. It serves as the single source of truth shared across `simmock-cli`, `mengdeck` (MengDeck, `xm928042/mengdeck`), and `simmock-server`.

---

## Design Principles & Invariants

- **Zero JS Sandbox**: No JavaScript engine is embedded. Pre/post-request transformations and assertions rely strictly on native Rust expressions (`minijinja` sandbox) and declarative step pipelines.
- **Memory Safety**: Enforces `#![forbid(unsafe_code)]` across the entire Cargo workspace.
- **Pluggable Outbound Security (`OutboundPolicy`)**: Network egress policy is injected by the host runtime (`DesktopLocalPolicy` for local debugging or `ServerStrictPolicy` for strict SSRF and DNS-rebinding protection).
- **Zero Plaintext Secrets**: Project exports, sync payloads, distributed worker contexts, and bilingual error messages sanitize credentials; secrets are resolved on demand via `SecretProvider`.
- **Golden Tests Contract Lock**: `golden_tests/` maintains 100+ cross-platform golden fixtures locking behavior across Faker generation, template directives, matcher rules, and protocol schemas.

---

## Workspace Layout

| Path / Crate | Responsibility |
| :--- | :--- |
| `crates/simmock-faker` | Checksum-valid Chinese data generators (National ID, USCC, bank card Luhn, carrier prefixes) plus embedded data for 12 mainstream locales |
| `crates/simmock-template` | Sandboxed `minijinja` evaluation, JSON AST directives (`$set`, `$if`/`$then`/`$else`, `$switch`, `$raw`, `repeat()`), built-in helpers, `BilingualError`, and `OutboundPolicy` |
| `crates/simmock-matcher` | Multi-protocol dynamic routing and stub matching (HTTP, GraphQL, SSE, WebSocket, gRPC), `templatize`, and `schema_diff` |
| `crates/simmock-protocol` | Unified project envelope (`SimMockProjectEnvelope`), dual-track environments (`local`/`server`), Canonical Hash sync planner, OpenAPI/Postman/HAR importers & exporters, and TypeScript contract generator |
| `crates/simmock-runner` | Multi-protocol mock server & execution engine (HTTP, GraphQL, SSE, WebSocket, gRPC, MySQL/PostgreSQL/SQLite/Redis), three-phase `Scenario` (`setup`/`main`/`teardown`), HDR Histogram load engine, and HTTP/2 gRPC distributed workers (`GrpcRemoteWorker` / `GrpcRemoteWorkerServer`) |
| `crates/simmock-cli` | Standalone CLI and isolated load-test worker (`--stdio-ipc` and `--grpc-listen`) |
| `golden_tests/` | Golden test suites (`builtin_functions.json`, `faker_cn_and_locales.json`, `matcher_protocols.json`, `protocol_contracts.json`, `template_directives.json`) |
| `schemas/` | `simmock-project.schema.json` and generated TypeScript definitions (`generated/contracts.ts`) |

---

## `simmock-cli` Usage

```bash
# Inspect crate dependency metadata
simmock-cli --info

# Validate a SimMock project directory (--strict enables extended checks)
simmock-cli validate ./mock --strict

# Start local multi-protocol mock server (127.0.0.1 by default, --lan exposes LAN interface)
simmock-cli mock serve ./mock --port 8080

# Execute a three-phase scenario and emit JUnit XML
simmock-cli run ./mock --scenario checkout-e2e --env local --junit report.xml

# Run single-node load plan (non-loopback targets require --confirm-target)
simmock-cli load ./mock --plan peak-load

# Start a remote HTTP/2 gRPC load worker node (with optional Bearer token auth)
SIMMOCK_WORKER_TOKEN=your-secret simmock-cli worker --grpc-listen 0.0.0.0:50051 --auth-token-env SIMMOCK_WORKER_TOKEN

# Run distributed load execution across multiple remote gRPC workers with lossless HDR merge
SIMMOCK_WORKER_TOKEN=your-secret simmock-cli load ./mock --plan peak-load \
  --remote-workers http://127.0.0.1:50051,http://127.0.0.1:50052 \
  --worker-token-env SIMMOCK_WORKER_TOKEN

# Spawn desktop-isolated stdio worker (NDJSON over stdio)
simmock-cli worker --stdio-ipc

# Import, export, and dual-track environment sync
simmock-cli import postman ./collection.json -o ./mock
simmock-cli export ./mock openapi -o ./openapi.json
simmock-cli sync pull ./mock --server https://mock.example.internal --env-scope server
simmock-cli sync push ./mock --server https://mock.example.internal --env-scope local --conflict prefer-local
```

---

## Build & Verification

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
