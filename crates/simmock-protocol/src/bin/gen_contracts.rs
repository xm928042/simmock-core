//! Generates deterministic JSON Schema and TypeScript contract artifacts under `schemas/`.

use std::fs;
use std::path::PathBuf;

use simmock_protocol::{
    render_mcp_tools_schema_json, render_project_schema_json, render_typescript_contracts,
};

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|dir| dir.parent())
        .expect("simmock-protocol must live at <workspace>/crates/simmock-protocol");

    let schema_path = workspace_root.join("schemas/simmock-project.schema.json");
    let mcp_schema_path = workspace_root.join("schemas/simmock-mcp-tools.schema.json");
    let ts_path = workspace_root.join("schemas/generated/contracts.ts");

    if let Some(parent) = schema_path.parent() {
        fs::create_dir_all(parent).expect("create schemas directory");
    }
    if let Some(parent) = ts_path.parent() {
        fs::create_dir_all(parent).expect("create schemas/generated directory");
    }

    fs::write(&schema_path, render_project_schema_json())
        .expect("write schemas/simmock-project.schema.json");
    fs::write(&mcp_schema_path, render_mcp_tools_schema_json())
        .expect("write schemas/simmock-mcp-tools.schema.json");
    fs::write(&ts_path, render_typescript_contracts())
        .expect("write schemas/generated/contracts.ts");

    println!("Generated {}", schema_path.display());
    println!("Generated {}", mcp_schema_path.display());
    println!("Generated {}", ts_path.display());
}
