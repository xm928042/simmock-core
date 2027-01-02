//! Multi-protocol request matching, templatization, and schema diffing for SimMock.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simmock_template::BilingualError;

pub mod error;
pub mod explain;
pub mod jsonpath;
pub mod predicate;
pub mod protocols;
pub mod route;
pub mod schema_diff;
pub mod templatize;

pub use error::{
    compile_linear_regex, compile_linear_regex_opts, invalid_jsonpath, invalid_regex,
    invalid_route, template_eval_failed, REGEX_SIZE_LIMIT,
};
pub use explain::{explain_http_match, HttpMatchExplainResult};
pub use jsonpath::{eval_jsonpath, JsonPathResult};
pub use predicate::{
    evaluate_operator, evaluate_operator_with_options, evaluate_rule, lookup_case_insensitive,
    match_stub, match_stub_detailed, DetailedStubMatchResult, ExampleFailureDetail,
    FailedConditionDetail, FailedConditionKind, MatchRequest, PredicateRule, RuleEvalResult,
    StubCandidate, StubMatchResult, MATCH_DIAG_MAX_CONDITIONS, MATCH_DIAG_MAX_EXAMPLES,
    MATCH_DIAG_MAX_VARS,
};
pub use protocols::{
    evaluate_ws_message, match_graphql, match_grpc, match_sse, match_ws_handshake,
    normalize_sse_event_id, resolve_sse_resume, GraphQlMatchResult, GraphQlRequest,
    GraphQlStubRule, GrpcMatchResult, GrpcRequest, GrpcStubRule, SseEventRule, SseMatchResult,
    SseRequest, SseResumePlan, SseStubRule, WsFrameMessage, WsHandshakeRequest, WsHandshakeResult,
    WsHandshakeRule, WsMessageResult, WsMessageRule, WsRulesConfig,
};
pub use route::{
    match_route, CompiledRoutes, RouteCandidate, RouteMatchResult, RouteMissDiagnosis,
    RouteRequest, MATCH_DIAG_MAX_METHODS,
};
pub use schema_diff::{
    schema_diff, schema_diff_samples, SchemaDiffEntry, SchemaDiffKind, SchemaDiffOptions,
    SchemaDiffReport,
};
pub use templatize::{templatize, TemplatizeOptions};

/// Route path matching strategy ordered by precedence (`Exact > Template > Contains > Regex`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    /// Exact literal path match (precedence 4).
    Exact,
    /// Parameterized route template match, such as `/orders/{id}` (precedence 3).
    Template,
    /// Substring match (precedence 2).
    Contains,
    /// Linear-time regular expression match (precedence 1).
    Regex,
}

impl MatchType {
    /// Returns the route matching precedence weight (`Exact = 4`, `Template = 3`, `Contains = 2`, `Regex = 1`).
    #[must_use]
    pub const fn precedence(self) -> u8 {
        match self {
            Self::Exact => 4,
            Self::Template => 3,
            Self::Contains => 2,
            Self::Regex => 1,
        }
    }
}

/// Logical combinator across multiple stub match conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// All configured match conditions must pass.
    #[default]
    All,
    /// At least one configured match condition must pass.
    Any,
}

/// Comparison operator for header, query, path, body, and assertion matchers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MatchOperator {
    /// Value equals the expected value.
    EqualTo,
    /// Value does not equal the expected value.
    NotEqual,
    /// String or collection contains the expected substring/element.
    Contains,
    /// String or collection does not contain the expected substring/element.
    NotContains,
    /// Value matches a linear-time regular expression.
    Matches,
    /// Target path/field exists.
    Exists,
    /// Target path/field is absent.
    Absent,
}

/// Diagnostic trace emitted by multi-protocol route and stub evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct MatchDiagnostics {
    /// Whether a stub or rule matched.
    pub matched: bool,
    /// Key of the matched API route (for example `"POST:/orders"`), if any.
    pub matched_api_key: Option<String>,
    /// Name of the matched stub example, if any.
    pub matched_example_name: Option<String>,
    /// Route matching strategy that succeeded, if any.
    pub match_type: Option<MatchType>,
    /// Computed specificity score used for tie-breaking.
    pub score: u32,
    /// Human-readable step-by-step evaluation reasons.
    pub reasons: Vec<String>,
    /// Bilingual diagnostics raised during evaluation (for example invalid regex).
    pub errors: Vec<BilingualError>,
}

/// Returns the crate identifier for diagnostic smoke checks.
#[must_use]
pub const fn crate_name() -> &'static str {
    "simmock-matcher"
}

/// Verifies upstream dependency linkage to `simmock-template`.
#[must_use]
pub const fn upstream_template_name() -> &'static str {
    simmock_template::crate_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_upstream_template() {
        assert_eq!(crate_name(), "simmock-matcher");
        assert_eq!(upstream_template_name(), "simmock-template");
    }

    #[test]
    fn match_type_precedence_and_serde_contract() {
        assert!(MatchType::Exact.precedence() > MatchType::Template.precedence());
        assert!(MatchType::Template.precedence() > MatchType::Contains.precedence());
        assert!(MatchType::Contains.precedence() > MatchType::Regex.precedence());

        assert_eq!(
            serde_json::to_string(&MatchType::Exact).expect("serialize"),
            "\"exact\""
        );
        assert_eq!(
            serde_json::to_string(&MatchMode::All).expect("serialize"),
            "\"all\""
        );
        assert_eq!(
            serde_json::to_string(&MatchMode::Any).expect("serialize"),
            "\"any\""
        );
    }

    #[test]
    fn match_operator_serializes_as_camel_case_contract() {
        let cases = [
            (MatchOperator::EqualTo, "\"equalTo\""),
            (MatchOperator::NotEqual, "\"notEqual\""),
            (MatchOperator::Contains, "\"contains\""),
            (MatchOperator::NotContains, "\"notContains\""),
            (MatchOperator::Matches, "\"matches\""),
            (MatchOperator::Exists, "\"exists\""),
            (MatchOperator::Absent, "\"absent\""),
        ];

        for (op, expected_json) in cases {
            let encoded = serde_json::to_string(&op).expect("serialize operator");
            assert_eq!(encoded, expected_json);
            let decoded: MatchOperator =
                serde_json::from_str(&encoded).expect("deserialize operator");
            assert_eq!(decoded, op);
        }
    }
}
