# simmock-core

Pure-Rust shared core workspace for the SimMock platform.

## Architecture

`simmock-core` provides the single source of truth for data generation, template evaluation, protocol matching, project contracts, execution runners, and CLI tooling.

### Crate Dependency DAG

```text
simmock-faker
  └── simmock-template
        ├── simmock-matcher
        │     └── simmock-protocol
        │           └── simmock-runner
        │                 └── simmock-cli
        └── simmock-protocol
```

- `simmock-faker`: Locale-aware synthetic data generators (including Chinese checksum identifiers and major locales).
- `simmock-template`: Sandboxed template evaluation and JSON AST directives.
- `simmock-matcher`: Multi-protocol request matching, templatization, and schema diffing.
- `simmock-protocol`: Canonical project contract models, JSON Schema definitions, canonical hashing, and format converters.
- `simmock-runner`: Multi-protocol execution engine, scenario runner, outbound policy abstraction, and load-test worker core.
- `simmock-cli`: Command-line interface and isolated load-test worker binary.

## Verification

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

Apache-2.0. See [LICENSE](LICENSE).
