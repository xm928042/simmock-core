//! Native JSON exchange formats, diagnostics, and shared import/export helpers.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::BilingualError;

use crate::bank_migration::{
    has_legacy_bank_arrays, migrate_legacy_bank_json, rewrite_legacy_template_refs_in_project,
};
use crate::model::{ApiSpec, EnvironmentScope, SimMockProjectEnvelope};
use crate::validate::{validate_project_json_secrets, validate_project_secrets};

/// Supported import source formats for SimMock project conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    /// Native SimMock project contract JSON (`"simmock-project"`).
    Native,
    /// Postman Collection or Environment JSON.
    PostmanCollection,
    /// OpenAPI 3.0/3.1 or Swagger 2.0 specification (JSON or YAML).
    OpenApi,
    /// Shell cURL command invocation.
    Curl,
    /// HTTP Archive (HAR) capture JSON.
    Har,
    /// Protocol Buffers (`.proto`) schema definition.
    Proto,
    /// `websocat` command invocation targeting a WebSocket endpoint.
    Websocat,
}

/// User-supplied defaults and scope controls applied during project import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ImportOptions {
    /// Optional project code slug override.
    pub project_code: Option<String>,
    /// Optional project display name override.
    pub project_name: Option<String>,
    /// Default single-port listener for generated project metadata.
    pub default_port: u16,
    /// Default faker locale code (for example `"zh_CN"`).
    pub faker_locale: String,
    /// Dual-track ownership scope assigned to imported environments.
    pub environment_scope: EnvironmentScope,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            project_code: None,
            project_name: None,
            default_port: 9000,
            faker_locale: "zh_CN".to_string(),
            environment_scope: EnvironmentScope::Local,
        }
    }
}

/// Severity level for non-fatal diagnostics emitted during import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportWarningSeverity {
    /// Informational conversion note.
    Info,
    /// Actionable warning (for example credential scrubbing or skipped script).
    Warning,
}

/// Bilingual diagnostic item emitted by an importer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportDiagnostic {
    /// Diagnostic severity level.
    pub severity: ImportWarningSeverity,
    /// Stable dotted diagnostic code.
    pub code: String,
    /// Simplified Chinese diagnostic message.
    pub message_zh: String,
    /// English diagnostic message.
    pub message_en: String,
    /// Optional source location hint (endpoint path, line, or variable key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Report entry for an external script (`pm.*` JS) that was intentionally skipped
/// under SimMock's zero-JS-sandbox rule, paired with native step suggestions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkippedScriptReport {
    /// API endpoint or folder name owning the script.
    pub api_name: String,
    /// Lifecycle hook name (for example `"prerequest"` or `"test"`).
    pub event: String,
    /// Original unexecuted script text.
    pub script: String,
    /// Simplified Chinese suggestion for replacing the script with SimMock native steps.
    pub suggestion_zh: String,
    /// English suggestion for replacing the script with SimMock native steps.
    pub suggestion_en: String,
}

/// Summary counts produced by an import operation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ImportStats {
    /// Number of imported logical directories.
    pub directories: usize,
    /// Number of imported API endpoints.
    pub apis: usize,
    /// Total number of imported mock stub examples across all APIs.
    pub examples: usize,
    /// Number of imported environments.
    pub environments: usize,
    /// Number of imported external asset manifest entries.
    pub assets: usize,
    /// Number of skipped source items (such as static assets in HAR).
    pub skipped_items: usize,
    /// Number of skipped scripts recorded in [`ImportReport::skipped_scripts`].
    pub skipped_scripts: usize,
}

/// Complete output envelope returned by every SimMock project importer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportReport {
    /// Detected or selected import source format.
    pub format: ImportFormat,
    /// Converted and secret-validated project contract envelope.
    pub project: SimMockProjectEnvelope,
    /// Non-fatal conversion diagnostics and security warnings.
    #[serde(default)]
    pub diagnostics: Vec<ImportDiagnostic>,
    /// External scripts skipped under zero-JS-sandbox policy.
    #[serde(default)]
    pub skipped_scripts: Vec<SkippedScriptReport>,
    /// Summary counters for converted entities and skipped items.
    pub stats: ImportStats,
}

/// Returns the canonical bilingual error for unsupported JMeter `.jmx` inputs.
#[must_use]
pub fn unsupported_jmx_error() -> BilingualError {
    BilingualError::new(
        "protocol.unsupported_format_jmx",
        "不支持导入 JMeter `.jmx` 格式文件，请改用原生 JSON、Postman、OpenAPI、cURL、HAR、`.proto` 或 websocat",
        "Importing JMeter `.jmx` format is not supported; use native JSON, Postman, OpenAPI, cURL, HAR, `.proto`, or websocat instead",
    )
}

/// Imports a native SimMock project JSON payload after inspecting raw JSON secrets.
pub fn import_native_json(raw: &str) -> Result<ImportReport, BilingualError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(BilingualError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的项目 JSON 数据",
            "Import input is empty; provide a valid project JSON payload",
        ));
    }

    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(unsupported_jmx_error());
    }

    let mut raw_value: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
        BilingualError::new(
            "protocol.invalid_json",
            format!("无效的 JSON 内容：{err}"),
            format!("Invalid JSON payload: {err}"),
        )
    })?;

    validate_project_json_secrets(&raw_value)?;

    let mut diagnostics = Vec::new();
    let mut legacy_rewrites = Vec::new();
    if let Some(bank_val) = raw_value.get("bank").filter(|v| has_legacy_bank_arrays(v)) {
        let apis_preview: Vec<ApiSpec> = raw_value
            .get("apis")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let (migrated_bank, mig_report) = migrate_legacy_bank_json(bank_val, &apis_preview)?;
        if !mig_report.is_empty() {
            diagnostics.push(ImportDiagnostic {
                severity: ImportWarningSeverity::Warning,
                code: "protocol.legacy_bank_migrated".to_owned(),
                message_zh: format!(
                    "已将旧版数据银行数组迁移为变量集：变量 {} 个、操作 {} 个、派生集合 [{}]、清洗符号 {} 个、重命名 {} 项",
                    mig_report.migrated_variables,
                    mig_report.migrated_operations,
                    mig_report.derived_sets.join(", "),
                    mig_report.derived_symbols.len(),
                    mig_report.renamed_keys.len()
                ),
                message_en: format!(
                    "Migrated legacy bank arrays into variable sets: {} variables, {} operations, sets [{}], {} derived symbols, {} renamed keys",
                    mig_report.migrated_variables,
                    mig_report.migrated_operations,
                    mig_report.derived_sets.join(", "),
                    mig_report.derived_symbols.len(),
                    mig_report.renamed_keys.len()
                ),
                location: Some("bank".to_owned()),
            });
            legacy_rewrites = mig_report.rewrites;
            let migrated_val = serde_json::to_value(&migrated_bank).map_err(|err| {
                BilingualError::new(
                    "protocol.invalid_project_payload",
                    format!("序列化迁移后的数据银行失败：{err}"),
                    format!("Failed to serialize migrated bank payload: {err}"),
                )
            })?;
            if let Some(root_obj) = raw_value.as_object_mut() {
                root_obj.insert("bank".to_owned(), migrated_val);
            }
        }
    }

    let mut project: SimMockProjectEnvelope = serde_json::from_value(raw_value).map_err(|err| {
        BilingualError::new(
            "protocol.invalid_project_payload",
            format!("无效的 SimMock 项目契约内容：{err}"),
            format!("Invalid SimMock project contract payload: {err}"),
        )
    })?;

    if !legacy_rewrites.is_empty() {
        rewrite_legacy_template_refs_in_project(&mut project, &legacy_rewrites);
    }

    validate_project_secrets(&project)?;

    let stats = compute_stats(&project, 0, 0);
    Ok(ImportReport {
        format: ImportFormat::Native,
        project,
        diagnostics,
        skipped_scripts: Vec::new(),
        stats,
    })
}

/// Validates secrets and exports a [`SimMockProjectEnvelope`] as native JSON.
pub fn export_native_json(
    project: &SimMockProjectEnvelope,
    pretty: bool,
) -> Result<String, BilingualError> {
    validate_project_secrets(project)?;

    let serialized = if pretty {
        serde_json::to_string_pretty(project)
    } else {
        serde_json::to_string(project)
    };

    serialized.map_err(|err| {
        BilingualError::new(
            "protocol.serialize_failed",
            format!("项目契约 JSON 序列化失败：{err}"),
            format!("Failed to serialize project contract to JSON: {err}"),
        )
    })
}

/// Returns `true` when a variable or header name denotes a sensitive credential.
#[must_use]
pub fn is_secret_variable_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    let compact: String = lower.chars().filter(char::is_ascii_alphanumeric).collect();
    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "secret",
        "token",
        "password",
        "passwd",
        "apikey",
        "accesskey",
        "privatekey",
        "signingkey",
        "encryptionkey",
        "masterkey",
        "credential",
        "passphrase",
        "bearer",
        "authorization",
        "jwt",
    ];
    if SENSITIVE_SUBSTRINGS
        .iter()
        .any(|needle| compact.contains(needle))
    {
        return true;
    }

    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| matches!(seg, "pwd" | "auth" | "pass"))
}

fn normalize_slug_chars(input: &str) -> String {
    let mut slug = String::with_capacity(input.len());
    let mut prev_dash = false;

    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }

    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

/// Normalizes an arbitrary display name into a non-empty lowercase ASCII slug.
///
/// When `raw` yields no ASCII alphanumeric characters, `fallback` is normalized
/// through the same rules (defaulting to `"project"` if `fallback` also yields
/// an empty slug).
#[must_use]
pub fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let slug = normalize_slug_chars(raw);
    if !slug.is_empty() {
        return slug;
    }

    let normalized_fallback = normalize_slug_chars(fallback);
    if normalized_fallback.is_empty() {
        "project".to_string()
    } else {
        normalized_fallback
    }
}

/// Computes [`ImportStats`] from a converted [`SimMockProjectEnvelope`].
#[must_use]
pub fn compute_stats(
    project: &SimMockProjectEnvelope,
    skipped_items: usize,
    skipped_scripts: usize,
) -> ImportStats {
    ImportStats {
        directories: project.directories.len(),
        apis: project.apis.len(),
        examples: project.apis.iter().map(|api| api.examples.len()).sum(),
        environments: project.environments.len(),
        assets: project.assets_manifest.len(),
        skipped_items,
        skipped_scripts,
    }
}

/// Returns the current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn current_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{
        ApiSpec, AssetKind, AssetManifestEntry, BankSpec, DataSourceSpec, DataSourceType,
        EnvVariableSpec, EnvironmentSpec, ExampleStub, ProjectMeta, ProtocolKind, PROJECT_FORMAT,
    };
    use simmock_matcher::{MatchMode, MatchType};

    fn sample_project() -> SimMockProjectEnvelope {
        SimMockProjectEnvelope {
            format: PROJECT_FORMAT.to_string(),
            exported_at: "2026-12-04T00:00:00Z".to_string(),
            project: ProjectMeta {
                code: "orders-demo".to_string(),
                name: "Orders Demo".to_string(),
                description: "Demo project".to_string(),
                faker_locale: "zh_CN".to_string(),
                base_path: String::new(),
                default_port: 9000,
                global_headers: BTreeMap::new(),
                upstream_proxy: None,
            },
            directories: vec!["/orders".to_string()],
            environments: vec![EnvironmentSpec {
                slug: "local-dev".to_string(),
                name: "Local Dev".to_string(),
                scope: EnvironmentScope::Local,
                is_default: true,
                variables: vec![EnvVariableSpec {
                    key: "API_TOKEN".to_string(),
                    default_value: None,
                    is_secret: true,
                    description: "Secret in keychain".to_string(),
                }],
            }],
            apis: vec![ApiSpec {
                protocol: ProtocolKind::Http,
                directory_path: "/orders".to_string(),
                method: "GET".to_string(),
                path: "/orders".to_string(),
                match_type: MatchType::Exact,
                priority: 10,
                name: "List Orders".to_string(),
                description: String::new(),
                sort_order: 0,
                pre_steps: Vec::new(),
                post_steps: Vec::new(),
                grpc: None,
                assertions: Vec::new(),
                examples: vec![
                    ExampleStub {
                        name: "ok".to_string(),
                        match_headers: BTreeMap::new(),
                        match_query: BTreeMap::new(),
                        match_body: BTreeMap::new(),
                        match_mode: MatchMode::All,
                        match_path_params: BTreeMap::new(),
                        pre_steps: Vec::new(),
                        status_code: 200,
                        response_headers: BTreeMap::new(),
                        response_body: "[]".to_string(),
                        response_format: "json".to_string(),
                        response_delay: 0,
                        delay_strategy: "fixed".to_string(),
                        delay_min: 0,
                        delay_max: 0,
                        asset_delivery: "inline".to_string(),
                        is_recorded: false,
                        sort_order: 0,
                        is_default: true,
                        sse_events: None,
                        ws_rules: None,
                    },
                    ExampleStub {
                        name: "empty".to_string(),
                        match_headers: BTreeMap::new(),
                        match_query: BTreeMap::new(),
                        match_body: BTreeMap::new(),
                        match_mode: MatchMode::All,
                        match_path_params: BTreeMap::new(),
                        pre_steps: Vec::new(),
                        status_code: 204,
                        response_headers: BTreeMap::new(),
                        response_body: String::new(),
                        response_format: "text".to_string(),
                        response_delay: 0,
                        delay_strategy: "fixed".to_string(),
                        delay_min: 0,
                        delay_max: 0,
                        asset_delivery: "inline".to_string(),
                        is_recorded: false,
                        sort_order: 1,
                        is_default: false,
                        sse_events: None,
                        ws_rules: None,
                    },
                ],
            }],
            bank: BankSpec {
                datasources: vec![DataSourceSpec {
                    key: "ds-local".to_string(),
                    name: "Local SQLite".to_string(),
                    scope: EnvironmentScope::Local,
                    managed_by_server: false,
                    db_type: DataSourceType::Sqlite,
                    host: String::new(),
                    port: None,
                    database_name: "./dev.db".to_string(),
                    username: String::new(),
                    secret_ref: None,
                    is_enabled: true,
                }],
                sets: Vec::new(),
            },
            scenarios: Vec::new(),
            load_plans: Vec::new(),
            assets_manifest: vec![AssetManifestEntry {
                asset_key: "proto-orders".to_string(),
                kind: AssetKind::Proto,
                relative_path: "protos/orders.proto".to_string(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
                size_bytes: 0,
                mime_type: "text/plain".to_string(),
            }],
        }
    }

    #[test]
    fn native_import_export_roundtrip() {
        let original = sample_project();
        let pretty = export_native_json(&original, true).expect("pretty export must succeed");
        assert!(pretty.contains('\n'));
        let compact = export_native_json(&original, false).expect("compact export must succeed");
        assert!(!compact.contains('\n'));

        let report = import_native_json(&pretty).expect("native import must succeed");
        assert_eq!(report.format, ImportFormat::Native);
        assert_eq!(report.project, original);
        assert!(report.diagnostics.is_empty());
        assert!(report.skipped_scripts.is_empty());
        assert_eq!(
            report.stats,
            ImportStats {
                directories: 1,
                apis: 1,
                examples: 2,
                environments: 1,
                assets: 1,
                skipped_items: 0,
                skipped_scripts: 0,
            }
        );
    }

    #[test]
    fn native_import_rejects_jmx_with_expected_error_code() {
        let jmx = r#"<?xml version="1.0" encoding="UTF-8"?>
<jmeterTestPlan properties="5.0">
  <hashTree/>
</jmeterTestPlan>"#;
        let err = import_native_json(jmx).expect_err("JMX must be rejected");
        assert_eq!(err.code, "protocol.unsupported_format_jmx");
        assert!(!err.zh.is_empty());
        assert!(!err.en.is_empty());

        let direct = unsupported_jmx_error();
        assert_eq!(direct.code, "protocol.unsupported_format_jmx");
    }

    #[test]
    fn native_import_rejects_empty_and_invalid_payloads() {
        let empty_err = import_native_json("   \n\t ").expect_err("empty input must fail");
        assert_eq!(empty_err.code, "protocol.empty_input");

        let json_err = import_native_json("{not valid json").expect_err("bad JSON must fail");
        assert_eq!(json_err.code, "protocol.invalid_json");

        let shape_err =
            import_native_json(r#"{"hello":"world"}"#).expect_err("wrong JSON shape must fail");
        assert_eq!(shape_err.code, "protocol.invalid_project_payload");
    }

    #[test]
    fn native_import_rejects_raw_datasource_secret_keys_before_deserialization() {
        let mut val = serde_json::to_value(sample_project()).expect("serialize sample project");
        val["bank"]["datasources"][0]
            .as_object_mut()
            .expect("datasource object")
            .insert(
                "password".to_string(),
                serde_json::Value::String("raw-password".to_string()),
            );
        let raw_json = serde_json::to_string(&val).expect("serialize poisoned json");

        let err = import_native_json(&raw_json)
            .expect_err("raw datasource password must be rejected before deserialization");
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden");
    }

    #[test]
    fn native_export_rejects_plaintext_secret_variables() {
        let mut poisoned = sample_project();
        poisoned.environments[0].variables[0].default_value = Some("leaked-token".to_string());

        let err = export_native_json(&poisoned, false)
            .expect_err("export must reject plaintext secret values");
        assert_eq!(err.code, "protocol.secret_plaintext_forbidden");
    }

    #[test]
    fn shared_exchange_helpers_cover_secrets_slugs_and_timestamps() {
        for secret_key in [
            "API_KEY",
            "apiKey",
            "client_secret",
            "access_token",
            "db_password",
            "passwd",
            "private_key",
            "Authorization",
            "db_pwd",
            "basic_auth",
        ] {
            assert!(
                is_secret_variable_name(secret_key),
                "`{secret_key}` should be classified as secret"
            );
        }

        for non_secret in ["base_url", "page_key", "order_id", "author_name", "timeout_ms"] {
            assert!(
                !is_secret_variable_name(non_secret),
                "`{non_secret}` must not be flagged as secret"
            );
        }

        assert_eq!(sanitize_slug("Checkout Core!", "project"), "checkout-core");
        assert_eq!(sanitize_slug("  Hello__World  ", "project"), "hello-world");
        assert_eq!(sanitize_slug("---", "fallback-slug"), "fallback-slug");
        assert_eq!(
            sanitize_slug("---", "  Fallback Slug! "),
            "fallback-slug"
        );
        assert_eq!(sanitize_slug("---", "---"), "project");

        let ts = current_rfc3339();
        assert!(ts.ends_with('Z'));
        assert!(chrono::DateTime::parse_from_rfc3339(&ts).is_ok());
    }

    #[test]
    fn native_import_allows_valid_json_containing_jmeter_tag_in_body() {
        let mut project = sample_project();
        project.project.description = "Mentions <jmeterTestPlan in docs".to_string();
        project.apis[0].examples[0].response_body =
            r#"{"note":"<jmeterTestPlan>sample</jmeterTestPlan>"}"#.to_string();

        let exported = export_native_json(&project, true).expect("export must succeed");
        let report = import_native_json(&exported)
            .expect("valid JSON with <jmeterTestPlan inside payload must import cleanly");
        assert_eq!(report.project, project);
    }
}
