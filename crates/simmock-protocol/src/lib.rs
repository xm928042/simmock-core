//! Canonical project contract models, schemas, and format converters for SimMock.

pub mod bank_migration;
pub mod canonical;
pub mod codegen;
pub mod exchange;
pub mod importers;
pub mod mcp;
pub mod model;
pub mod secret_ref;
pub mod secret_scanner;
pub mod sync;
pub mod validate;

pub use bank_migration::{
    has_legacy_bank_arrays, migrate_legacy_bank_json, rewrite_legacy_template_refs_in_project,
    LegacyBankMigrationReport, LegacyVarRewrite,
};

pub use secret_ref::{
    bank_set_secret_ref, datasource_secret_ref, env_secret_ref, personal_or_project_prefix,
    secret_ref_env_var_name, server_profile_secret_ref,
};

pub use canonical::{canonical_sha256, personal_space_canonical_sha256, project_canonical_sha256};
pub use codegen::{
    render_mcp_tools_schema_json, render_project_schema_json, render_typescript_contracts,
};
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
    api_canonical_sha256, bank_canonical_sha256, bank_datasource_canonical_sha256,
    bank_set_canonical_sha256, classify_three_way, compute_personal_sync_plan,
    compute_project_sync_plan, environment_canonical_sha256, load_plan_canonical_sha256,
    plan_personal_three_way_actions, saved_request_canonical_sha256, scenario_canonical_sha256,
    PersonalChange, PersonalIncrementalPushRequest, PersonalMergeAction, PersonalMergeInput,
    SyncAction, SyncConflictStatus, SyncEntityKind, SyncItemDiff, SyncPlan,
};

pub use model::{
    bank_var_symbol, builtin_global_set_spec, validate_project_code, ApiSpec, AssertionSpec,
    AssetKind, AssetManifestEntry, BankHttpConfigSpec, BankHttpFormFieldSpec, BankOperationSpec,
    BankOperationType,
    BankSpec, BankVariableSetSpec, BankVariableSpec, CaptureRuleSpec, DataSourceSpec,
    DataSourceType, DatasetBindingSpec, DatasetSharingMode, EnvVariableSpec, EnvironmentScope,
    EnvironmentSpec, ExampleStub, ExtractRuleSpec, GrpcCallType, GrpcMethodSpec, LatencySummaryMs,
    LoadPlanSpec, LoadProfileMode, LoadProfileSpec, LoadReportEnvelope, LoadReportSource,
    LoadReportSummary, LoadStageSpec, LoadTimeseriesPoint, PersonalSpaceEnvelope, ProjectMeta,
    ProtocolKind, RequestAuthKind, RequestAuthSpec, SavedRequestSpec, ScenarioSpec,
    ScenarioStepKind, ScenarioStepSpec, SimMockProjectEnvelope, SlaOperator, SlaResultEntry,
    SlaRuleSpec, SseEventSpec, UpstreamProxySpec, WsFrameSpec, WsFrameType, WsIntervalPushSpec,
    WsOnMessageRule, WsRulesSpec, BANK_SET_RESERVED_SLUGS, LOAD_REPORT_FORMAT, PROJECT_FORMAT,
    RESERVED_PROJECT_CODES,
};
pub use secret_scanner::validate_saved_request_local_storage;
pub use validate::{
    contains_pem_private_key_in_json, contains_pem_private_key_in_str,
    contains_smp_or_smu_token_in_json, contains_smp_or_smu_token_in_str,
    has_non_templated_bearer_literal, is_sensitive_request_key, sanitize_personal_space_for_sync,
    strip_auth_scheme_prefixes, strip_template_placeholders, validate_bank_set_slug,
    validate_bank_spec, validate_bank_var_symbol, validate_load_report,
    validate_personal_space_json_secrets, validate_personal_space_secrets,
    validate_project_json_secrets, validate_project_secrets, ProtocolError,
    ERR_BUILTIN_SET_IMMUTABLE, ERR_DUPLICATE_BANK_OP, ERR_DUPLICATE_BANK_VAR,
    ERR_INVALID_BANK_SET_SLUG, ERR_INVALID_BANK_VAR_SYMBOL, ERR_INVALID_PROJECT_CODE,
    ERR_INVALID_STEP_SPEC, ERR_KEYCHAIN_LOCKED, ERR_REMOTE_SERVER_MISMATCH,
    ERR_SECRET_PLAINTEXT_FORBIDDEN, ERR_SYNC_BASE_REQUIRED, ERR_SYNC_CONFIRM_DELETES_REQUIRED,
    ERR_SYNC_CONFIRM_REPLACE_REQUIRED, ERR_SYNC_CONFLICT,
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
