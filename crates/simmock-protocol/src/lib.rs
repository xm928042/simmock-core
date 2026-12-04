//! Canonical project contract models, schemas, and format converters for SimMock.

pub mod canonical;
pub mod codegen;
pub mod model;
pub mod validate;

pub use canonical::{canonical_sha256, project_canonical_sha256};
pub use codegen::{render_project_schema_json, render_typescript_contracts};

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
