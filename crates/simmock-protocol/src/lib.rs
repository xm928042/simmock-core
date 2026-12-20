//! Canonical project contract models, schemas, and format converters for SimMock.

pub mod canonical;
pub mod codegen;
pub mod exchange;
pub mod importers;
pub mod model;
pub mod sync;
pub mod validate;

pub use canonical::{canonical_sha256, project_canonical_sha256};
pub use codegen::{render_project_schema_json, render_typescript_contracts};
pub use exchange::{
    compute_stats, current_rfc3339, export_native_json, import_native_json,
    is_secret_variable_name, sanitize_slug, unsupported_jmx_error, ImportDiagnostic, ImportFormat,
    ImportOptions, ImportReport, ImportStats, ImportWarningSeverity, SkippedScriptReport,
};
pub use importers::{
    detect_import_format, export_api_to_curl, export_openapi_json, export_openapi_yaml,
    export_postman_collection, export_proto, import_auto, import_curl, import_har, import_openapi,
    import_postman_collection, import_postman_environment, import_proto, import_websocat,
    parse_curl, parse_websocat, ParsedCurlRequest, ParsedWebsocatCommand,
};
pub use sync::{
    api_canonical_sha256, bank_canonical_sha256, classify_three_way, compute_project_sync_plan,
    environment_canonical_sha256, load_plan_canonical_sha256, scenario_canonical_sha256, SyncAction,
    SyncConflictStatus, SyncEntityKind, SyncItemDiff, SyncPlan,
};

pub use model::{
    ApiSpec, AssertionSpec, AssetKind, AssetManifestEntry, BankOperationSpec, BankOperationType,
    BankSpec, BankVariableScope, BankVariableSpec, CaptureRuleSpec, DataSourceSpec, DataSourceType,
    DatasetBindingSpec, DatasetSharingMode, EnvVariableSpec, EnvironmentScope, EnvironmentSpec,
    ExampleStub, ExtractRuleSpec, GrpcCallType, GrpcMethodSpec, LatencySummaryMs, LoadPlanSpec,
    LoadProfileMode, LoadProfileSpec, LoadReportEnvelope, LoadReportSource, LoadReportSummary,
    LoadStageSpec, LoadTimeseriesPoint, ProjectMeta, ProtocolKind, ScenarioSpec, ScenarioStepKind,
    ScenarioStepSpec, SimMockProjectEnvelope, SlaOperator, SlaResultEntry, SlaRuleSpec,
    SseEventSpec, UpstreamProxySpec, WsFrameSpec, WsFrameType, WsIntervalPushSpec,
    WsOnMessageRule, WsRulesSpec, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
};
pub use validate::{
    validate_load_report, validate_project_json_secrets, validate_project_secrets,
};

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-protocol"
}

/// Verifies upstream dependency linkage to `simmock-template` and `simmock-matcher`.
#[must_use]
pub const fn upstream_crates() -> (&'static str, &'static str) {
    (
        simmock_template::crate_name(),
        simmock_matcher::crate_name(),
    )
}

#[cfg(test)]
mod tests {
    use super::{crate_name, upstream_crates};

    #[test]
    fn links_upstream_template_and_matcher() {
        assert_eq!(crate_name(), "simmock-protocol");
        assert_eq!(
            upstream_crates(),
            ("simmock-template", "simmock-matcher")
        );
    }
}
