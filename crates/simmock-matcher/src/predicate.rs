//! Seven predicate operators, dynamic `${vars.*}` expectation evaluation, and stub specificity scoring.

use std::borrow::Cow;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use simmock_template::{ParsedRequestBody, TemplateEngine};

use crate::error::{compile_linear_regex_opts, invalid_regex, template_eval_failed};
use crate::jsonpath::{eval_jsonpath, validate_jsonpath, JsonPathResult};
use crate::{MatchDiagnostics, MatchMode, MatchOperator};

/// Upper bound on candidate examples returned in [`DetailedStubMatchResult::failed_examples`].
pub const MATCH_DIAG_MAX_EXAMPLES: usize = 5;

/// Upper bound on failed conditions recorded per example in [`ExampleFailureDetail::failed`].
pub const MATCH_DIAG_MAX_CONDITIONS: usize = 6;

/// Upper bound on undefined variable names recorded per failed condition.
pub const MATCH_DIAG_MAX_VARS: usize = 4;

/// Case-insensitive lookup helper for HTTP headers and gRPC metadata maps.
#[must_use]
pub fn lookup_case_insensitive<'a>(
    map: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    if let Some(exact) = map.get(key) {
        return Some(exact.as_str());
    }
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

/// Protocol-agnostic structured request evaluated by predicate rules and stub matching.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MatchRequest {
    /// Request method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Request path (e.g. `"/orders/42"`).
    pub path: String,
    /// HTTP headers (matched case-insensitively).
    pub headers: BTreeMap<String, String>,
    /// Query parameters (matched case-sensitively).
    pub query: BTreeMap<String, String>,
    /// Path parameters extracted from a template route.
    pub path_params: BTreeMap<String, String>,
    /// gRPC or protocol metadata (matched case-insensitively).
    pub metadata: BTreeMap<String, String>,
    /// Optional decoded JSON request or response body.
    pub body: Option<Value>,
    /// Optional raw request body text used for `$raw` / `raw_body` matching.
    pub raw_body: Option<String>,
    /// Optional detected request body format (`json`, `form_urlencoded`, `multipart_form_data`, `xml`, `text`, `empty`).
    pub body_format: Option<String>,
    /// Optional HTTP status code (for response assertions).
    pub status: Option<u16>,
    /// Optional gRPC status code (e.g. `"OK"`).
    pub grpc_status: Option<String>,
    /// Dynamic template variables exposed as `${vars.*}`.
    pub vars: BTreeMap<String, Value>,
}

impl MatchRequest {
    /// Populates `body`, `raw_body`, and `body_format` from a unified [`ParsedRequestBody`].
    #[must_use]
    pub fn with_parsed_body(mut self, parsed: &ParsedRequestBody) -> Self {
        self.body = parsed.structured.clone();
        self.raw_body = if parsed.raw_text.is_empty() {
            None
        } else {
            Some(parsed.raw_text.clone())
        };
        self.body_format = Some(parsed.format.as_str().to_owned());
        self
    }

    fn allows_stringly_scalars(&self) -> bool {
        matches!(
            self.body_format.as_deref(),
            Some("form_urlencoded" | "multipart_form_data" | "xml")
        )
    }
}

/// Single predicate rule comparing an extracted request target against an expected operand.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PredicateRule {
    /// Extraction target (e.g. `"jsonpath:$.currency"`, `"header:x-tenant"`, `"raw_body"`, `"status"`).
    pub target: String,
    /// Comparison operator.
    pub operator: MatchOperator,
    /// Expected operand (optional for `exists` / `absent`).
    #[serde(default)]
    pub expected: Option<Value>,
    /// Whether string / regex comparisons ignore case.
    #[serde(default, alias = "caseInsensitive")]
    pub case_insensitive: bool,
}

/// Candidate mock stub competing to handle a matched route.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StubCandidate {
    /// Optional stable example identifier (e.g. UUID string) echoed in failure diagnostics.
    pub example_id: Option<String>,
    /// Stub identifier or example name.
    pub name: String,
    /// Logical combinator across `predicates`.
    pub match_mode: MatchMode,
    /// Whether this stub is the fallback default stub.
    pub is_default: bool,
    /// Tie-breaker when specificity scores are equal (lower wins).
    pub sort_order: i32,
    /// Whether any rule was explicitly skipped because `enabled: false` / `disabled: true`.
    pub had_disabled_predicates: bool,
    /// Predicate rules evaluated against the incoming request.
    pub predicates: Vec<PredicateRule>,
}

impl StubCandidate {
    /// Creates a new non-default [`StubCandidate`] with the given `name` and `match_mode`.
    #[must_use]
    pub fn new(name: impl Into<String>, match_mode: MatchMode) -> Self {
        Self {
            example_id: None,
            name: name.into(),
            match_mode,
            is_default: false,
            sort_order: 0,
            had_disabled_predicates: false,
            predicates: Vec::new(),
        }
    }

    /// Sets the optional example ID echoed in structured failure diagnostics.
    #[must_use]
    pub fn with_example_id(mut self, example_id: impl Into<String>) -> Self {
        self.example_id = Some(example_id.into());
        self
    }

    /// Constructs a [`StubCandidate`] from optional header, query, path-param, and body maps.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_maps(
        name: impl Into<String>,
        match_mode: MatchMode,
        is_default: bool,
        sort_order: i32,
        match_headers: Option<&BTreeMap<String, Value>>,
        match_query: Option<&BTreeMap<String, Value>>,
        match_path_params: Option<&BTreeMap<String, Value>>,
        match_body: Option<&BTreeMap<String, Value>>,
    ) -> Self {
        Self {
            example_id: None,
            name: name.into(),
            match_mode,
            is_default,
            sort_order,
            had_disabled_predicates: false,
            predicates: Vec::new(),
        }
        .with_maps(match_headers, match_query, match_path_params, match_body)
    }

    /// Appends predicate rules derived from optional header, query, path-param, and body maps.
    #[must_use]
    pub fn with_maps(
        mut self,
        match_headers: Option<&BTreeMap<String, Value>>,
        match_query: Option<&BTreeMap<String, Value>>,
        match_path_params: Option<&BTreeMap<String, Value>>,
        match_body: Option<&BTreeMap<String, Value>>,
    ) -> Self {
        if let Some(headers) = match_headers {
            for (k, v) in headers {
                if let Some(rule) = rule_from_map_entry(format!("header:{k}"), v) {
                    self.predicates.push(rule);
                } else {
                    self.had_disabled_predicates = true;
                }
            }
        }
        if let Some(query) = match_query {
            for (k, v) in query {
                if let Some(rule) = rule_from_map_entry(format!("query:{k}"), v) {
                    self.predicates.push(rule);
                } else {
                    self.had_disabled_predicates = true;
                }
            }
        }
        if let Some(params) = match_path_params {
            for (k, v) in params {
                if let Some(rule) = rule_from_map_entry(format!("path_param:{k}"), v) {
                    self.predicates.push(rule);
                } else {
                    self.had_disabled_predicates = true;
                }
            }
        }
        if let Some(body) = match_body {
            for (k, v) in body {
                let target = normalize_body_target(k);
                if let Some(rule) = rule_from_map_entry(target, v) {
                    self.predicates.push(rule);
                } else {
                    self.had_disabled_predicates = true;
                }
            }
        }
        self
    }
}

fn is_shorthand_path(key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    let bytes = key.as_bytes();
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' || key.contains("..") {
        return false;
    }
    if key.contains('\'') || key.contains('"') || key.contains('\\') || key.contains('$') {
        return false;
    }
    if key.chars().any(char::is_whitespace) {
        return false;
    }
    let mut bracket_depth = 0usize;
    for ch in key.chars() {
        match ch {
            '[' => bracket_depth += 1,
            ']' => {
                if bracket_depth == 0 {
                    return false;
                }
                bracket_depth -= 1;
            }
            c if c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '#' | '*' | ':') => {}
            _ => return false,
        }
    }
    bracket_depth == 0
}

fn normalize_body_target(k: &str) -> String {
    let trimmed = k.trim();
    if trimmed == "$raw" || trimmed == "raw_body" {
        return "raw_body".to_owned();
    }
    if trimmed.starts_with("jsonpath:") {
        return trimmed.to_owned();
    }
    if trimmed.starts_with('$') {
        return format!("jsonpath:{trimmed}");
    }
    if is_shorthand_path(trimmed) {
        return format!("jsonpath:$.{trimmed}");
    }
    let escaped = k.replace('\\', "\\\\").replace('\'', "\\'");
    format!("jsonpath:$['{escaped}']")
}

fn is_rule_disabled(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("enabled").and_then(Value::as_bool) == Some(false)
        || obj.get("disabled").and_then(Value::as_bool) == Some(true)
}

fn rule_case_insensitive(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("caseInsensitive")
        .or_else(|| obj.get("case_insensitive"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn rule_from_map_entry(target: String, spec: &Value) -> Option<PredicateRule> {
    if let Value::Object(obj) = spec {
        if is_rule_disabled(obj) {
            return None;
        }
        let case_insensitive = rule_case_insensitive(obj);
        if let Some(op_val) = obj.get("operator") {
            if let Ok(operator) = serde_json::from_value::<MatchOperator>(op_val.clone()) {
                let expected = match operator {
                    MatchOperator::Exists | MatchOperator::Absent => None,
                    _ => obj.get("expected").or_else(|| obj.get("value")).cloned(),
                };
                return Some(PredicateRule {
                    target,
                    operator,
                    expected,
                    case_insensitive,
                });
            }
        }
        if obj.len() == 1 {
            if let Some((op_key, val)) = obj.iter().next() {
                if let Ok(operator) =
                    serde_json::from_value::<MatchOperator>(Value::String(op_key.clone()))
                {
                    let expected = match operator {
                        MatchOperator::Exists | MatchOperator::Absent => None,
                        _ => Some(val.clone()),
                    };
                    return Some(PredicateRule {
                        target,
                        operator,
                        expected,
                        case_insensitive: false,
                    });
                }
            }
        }
    }

    Some(PredicateRule {
        target,
        operator: MatchOperator::EqualTo,
        expected: Some(spec.clone()),
        case_insensitive: false,
    })
}

/// Outcome of evaluating a single [`PredicateRule`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RuleEvalResult {
    /// Whether the predicate passed.
    pub matched: bool,
    /// Diagnostics collected during evaluation.
    pub diagnostics: MatchDiagnostics,
}

/// Structured failure category emitted by [`match_stub_detailed`] (never contains values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailedConditionKind {
    /// Required target field was absent from the request.
    Missing,
    /// Target field was present when `absent` was expected.
    Unexpected,
    /// Value comparison did not pass the configured operator.
    Mismatch,
    /// Dynamic `${vars.*}` expectation referenced an undefined variable.
    VariableUndefined,
    /// Rule target JSONPath, regex, or template expression was invalid.
    BadExpr,
}

/// Zero-value-leak detail for a single failed predicate rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FailedConditionDetail {
    /// Logical group: `"headers"`, `"query"`, `"path"`, or `"body"`.
    pub group: String,
    /// Field or JSONPath key name (never a value).
    pub key: String,
    /// Operator name (`equalTo`, `contains`, ...).
    pub operator: String,
    /// Failure category.
    pub kind: FailedConditionKind,
    /// Undefined variable names referenced by `${...}` (empty unless `VariableUndefined`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_vars: Vec<String>,
}

/// Zero-value-leak diagnostic entry for a single candidate example that failed to match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExampleFailureDetail {
    /// Optional stable example ID (UUID string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example_id: Option<String>,
    /// Example display name.
    pub name: String,
    /// Whether this candidate is marked `is_default`.
    pub is_default: bool,
    /// Logical combinator (`"all"` or `"any"`).
    pub mode: String,
    /// `"conditions_failed"` or `"no_enabled_conditions"`.
    pub reason: String,
    /// Bounded list of failed conditions (at most [`MATCH_DIAG_MAX_CONDITIONS`]).
    pub failed: Vec<FailedConditionDetail>,
    /// Whether additional failed conditions were truncated.
    pub failed_truncated: bool,
}

/// Full outcome of [`match_stub_detailed`], including zero-value-leak per-example failure details.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct DetailedStubMatchResult {
    /// Whether any candidate stub matched.
    pub matched: bool,
    /// Name of the winning stub, if any.
    pub stub_name: Option<String>,
    /// Optional ID of the winning stub, if set.
    pub stub_example_id: Option<String>,
    /// Whether the winning stub is marked `is_default`.
    pub is_default: bool,
    /// Diagnostics collected across stub evaluation.
    pub diagnostics: MatchDiagnostics,
    /// Per-example failure trace (empty when matched, bounded to [`MATCH_DIAG_MAX_EXAMPLES`]).
    pub failed_examples: Vec<ExampleFailureDetail>,
    /// Whether additional failed examples were truncated.
    pub truncated: bool,
}

/// Outcome of selecting the most specific matching [`StubCandidate`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct StubMatchResult {
    /// Whether any candidate stub matched.
    pub matched: bool,
    /// Name of the winning stub, if any.
    pub stub_name: Option<String>,
    /// Whether the winning stub is marked `is_default`.
    pub is_default: bool,
    /// Diagnostics collected across stub evaluation.
    pub diagnostics: MatchDiagnostics,
}

fn number_as_i128(num: &serde_json::Number) -> Option<i128> {
    if let Some(i) = num.as_i64() {
        Some(i128::from(i))
    } else {
        num.as_u64().map(i128::from)
    }
}

fn float_equals_i128(f: f64, i: i128) -> bool {
    const MIN_I128_F64: f64 = -170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    const MAX_I128_PLUS_1_F64: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    if !f.is_finite() || f.fract() != 0.0 || !(MIN_I128_F64..MAX_I128_PLUS_1_F64).contains(&f) {
        return false;
    }
    let truncated = f as i128;
    truncated == i
}

fn numbers_equal(a: &serde_json::Number, b: &serde_json::Number) -> bool {
    if let (Some(ai), Some(bi)) = (number_as_i128(a), number_as_i128(b)) {
        return ai == bi;
    }
    match (a.as_f64(), b.as_f64()) {
        (Some(af), Some(bf)) => {
            if let Some(ai) = number_as_i128(a) {
                return float_equals_i128(bf, ai);
            }
            if let Some(bi) = number_as_i128(b) {
                return float_equals_i128(af, bi);
            }
            af == bf
        }
        _ => false,
    }
}

fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        _ => None,
    }
}

fn json_equal_opts(a: &Value, b: &Value, case_insensitive: bool, loose_scalars: bool) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(ab), Value::Bool(bb)) => ab == bb,
        (Value::Number(an), Value::Number(bn)) => numbers_equal(an, bn),
        (Value::String(as_), Value::String(bs)) => {
            if case_insensitive {
                as_.to_lowercase() == bs.to_lowercase()
            } else {
                as_ == bs
            }
        }
        (Value::String(as_), other) if loose_scalars => scalar_to_string(other).is_some_and(|bs| {
            if case_insensitive {
                as_.to_lowercase() == bs.to_lowercase()
            } else {
                as_ == &bs
            }
        }),
        (Value::Array(aa), Value::Array(ba)) => {
            aa.len() == ba.len()
                && aa
                    .iter()
                    .zip(ba.iter())
                    .all(|(x, y)| json_equal_opts(x, y, case_insensitive, loose_scalars))
        }
        (Value::Object(ao), Value::Object(bo)) => {
            ao.len() == bo.len()
                && ao.iter().all(|(k, v)| {
                    bo.get(k)
                        .is_some_and(|bv| json_equal_opts(v, bv, case_insensitive, loose_scalars))
                })
        }
        _ => false,
    }
}

fn value_contains_opts(
    actual: &Value,
    expected: &Value,
    case_insensitive: bool,
    loose_scalars: bool,
) -> Option<bool> {
    match (actual, expected) {
        (Value::String(haystack), Value::String(needle)) => Some(if case_insensitive {
            haystack.to_lowercase().contains(&needle.to_lowercase())
        } else {
            haystack.contains(needle.as_str())
        }),
        (Value::String(haystack), other) if loose_scalars => {
            let needle = scalar_to_string(other)?;
            Some(if case_insensitive {
                haystack.to_lowercase().contains(&needle.to_lowercase())
            } else {
                haystack.contains(&needle)
            })
        }
        (Value::Array(items), needle) => Some(
            items
                .iter()
                .any(|item| json_equal_opts(item, needle, case_insensitive, loose_scalars)),
        ),
        (Value::Object(map), Value::String(key)) => Some(if case_insensitive {
            let target = key.to_lowercase();
            map.keys().any(|k| k.to_lowercase() == target)
        } else {
            map.contains_key(key)
        }),
        (Value::Object(map), Value::Object(sub)) => Some(sub.iter().all(|(k, v)| {
            map.get(k)
                .is_some_and(|av| json_equal_opts(av, v, case_insensitive, loose_scalars))
        })),
        _ => None,
    }
}

/// Evaluates a [`MatchOperator`] against a resolved target value and optional expected operand
/// using strict JSON typing and case-sensitive comparison.
pub fn evaluate_operator(
    actual: &JsonPathResult<'_>,
    operator: MatchOperator,
    expected: Option<&Value>,
    diagnostics: &mut MatchDiagnostics,
) -> bool {
    evaluate_operator_with_options(actual, operator, expected, false, false, diagnostics)
}

/// Evaluates a [`MatchOperator`] with optional case-insensitive comparison and loose scalar
/// matching (for untyped `form_urlencoded` / `multipart_form_data` / `xml` payloads).
pub fn evaluate_operator_with_options(
    actual: &JsonPathResult<'_>,
    operator: MatchOperator,
    expected: Option<&Value>,
    case_insensitive: bool,
    loose_scalars: bool,
    diagnostics: &mut MatchDiagnostics,
) -> bool {
    match operator {
        MatchOperator::Exists => actual.is_present(),
        MatchOperator::Absent => actual.is_absent(),
        MatchOperator::EqualTo => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => json_equal_opts(act, exp, case_insensitive, loose_scalars),
            _ => false,
        },
        MatchOperator::NotEqual => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => !json_equal_opts(act, exp, case_insensitive, loose_scalars),
            _ => false,
        },
        MatchOperator::Contains => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => {
                value_contains_opts(act, exp, case_insensitive, loose_scalars).unwrap_or(false)
            }
            _ => false,
        },
        MatchOperator::NotContains => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => {
                value_contains_opts(act, exp, case_insensitive, loose_scalars)
                    .is_some_and(|hit| !hit)
            }
            _ => false,
        },
        MatchOperator::Matches => {
            let Some(Value::String(pattern)) = expected else {
                let err = invalid_regex("", "matches operator requires a string regex pattern");
                diagnostics.reasons.push(err.en.clone());
                diagnostics.errors.push(err);
                return false;
            };
            let re = match compile_linear_regex_opts(pattern, case_insensitive) {
                Ok(re) => re,
                Err(err) => {
                    diagnostics.reasons.push(err.en.clone());
                    diagnostics.errors.push(err);
                    return false;
                }
            };
            match actual.as_value() {
                Some(Value::String(s)) => re.is_match(s),
                Some(Value::Number(n)) => re.is_match(&n.to_string()),
                Some(Value::Bool(b)) => re.is_match(if *b { "true" } else { "false" }),
                _ => false,
            }
        }
    }
}

fn resolve_target<'a>(
    request: &'a MatchRequest,
    target: &str,
    diagnostics: &mut MatchDiagnostics,
) -> Result<JsonPathResult<'a>, ()> {
    if let Some(expr) = target.strip_prefix("jsonpath:") {
        return eval_jsonpath_against_body(request.body.as_ref(), expr, diagnostics);
    }
    if target.starts_with('$') {
        return eval_jsonpath_against_body(request.body.as_ref(), target, diagnostics);
    }
    if let Some(name) = target.strip_prefix("header:") {
        return Ok(lookup_case_insensitive(&request.headers, name)
            .map_or(JsonPathResult::Absent, |v| {
                JsonPathResult::Present(Cow::Owned(Value::String(v.to_owned())))
            }));
    }
    if let Some(name) = target.strip_prefix("metadata:") {
        return Ok(lookup_case_insensitive(&request.metadata, name)
            .map_or(JsonPathResult::Absent, |v| {
                JsonPathResult::Present(Cow::Owned(Value::String(v.to_owned())))
            }));
    }
    if let Some(name) = target.strip_prefix("query:") {
        return Ok(request.query.get(name).map_or(JsonPathResult::Absent, |v| {
            JsonPathResult::Present(Cow::Owned(Value::String(v.clone())))
        }));
    }
    if let Some(name) = target.strip_prefix("path_param:") {
        return Ok(request
            .path_params
            .get(name)
            .map_or(JsonPathResult::Absent, |v| {
                JsonPathResult::Present(Cow::Owned(Value::String(v.clone())))
            }));
    }

    match target {
        "method" => Ok(if request.method.is_empty() {
            JsonPathResult::Absent
        } else {
            JsonPathResult::Present(Cow::Owned(Value::String(request.method.clone())))
        }),
        "path" => Ok(if request.path.is_empty() {
            JsonPathResult::Absent
        } else {
            JsonPathResult::Present(Cow::Owned(Value::String(request.path.clone())))
        }),
        "status" => Ok(request.status.map_or(JsonPathResult::Absent, |code| {
            JsonPathResult::Present(Cow::Owned(Value::Number(code.into())))
        })),
        "grpc_status" => Ok(request
            .grpc_status
            .as_ref()
            .map_or(JsonPathResult::Absent, |s| {
                JsonPathResult::Present(Cow::Owned(Value::String(s.clone())))
            })),
        "body" => Ok(request.body.as_ref().map_or(JsonPathResult::Absent, |b| {
            JsonPathResult::Present(Cow::Borrowed(b))
        })),
        "raw_body" | "$raw" => {
            if let Some(raw) = request.raw_body.as_ref().filter(|s| !s.is_empty()) {
                Ok(JsonPathResult::Present(Cow::Owned(Value::String(
                    raw.clone(),
                ))))
            } else if let Some(b) = request.body.as_ref() {
                let s = match b {
                    Value::String(str_val) => str_val.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                if s.is_empty() {
                    Ok(JsonPathResult::Absent)
                } else {
                    Ok(JsonPathResult::Present(Cow::Owned(Value::String(s))))
                }
            } else {
                Ok(JsonPathResult::Absent)
            }
        }
        other => {
            diagnostics.reasons.push(format!(
                "unknown predicate target `{other}` resolved as absent"
            ));
            Ok(JsonPathResult::Absent)
        }
    }
}

fn eval_jsonpath_against_body<'a>(
    body: Option<&'a Value>,
    expr: &str,
    diagnostics: &mut MatchDiagnostics,
) -> Result<JsonPathResult<'a>, ()> {
    let Some(root) = body else {
        if let Err(err) = validate_jsonpath(expr) {
            diagnostics.reasons.push(err.en.clone());
            diagnostics.errors.push(err);
            return Err(());
        }
        return Ok(JsonPathResult::Absent);
    };

    match eval_jsonpath(root, expr) {
        Ok(res) => Ok(res),
        Err(err) => {
            diagnostics.reasons.push(err.en.clone());
            diagnostics.errors.push(err);
            Err(())
        }
    }
}

fn extract_undefined_var_names(raw: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            break;
        };
        let expr = after[..end].trim();
        let candidate: String = expr
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
            .collect();
        if !candidate.is_empty() && !vars.contains(&candidate) {
            vars.push(candidate);
            if vars.len() >= MATCH_DIAG_MAX_VARS {
                break;
            }
        }
        rest = &after[end + 1..];
    }
    vars
}

fn resolve_expected(
    request: &MatchRequest,
    expected: Option<&Value>,
    diagnostics: &mut MatchDiagnostics,
) -> Result<Option<Value>, FailedConditionKind> {
    match expected {
        Some(Value::String(raw)) if raw.contains("${") => {
            let form_value = if request.allows_stringly_scalars() {
                request
                    .body
                    .as_ref()
                    .filter(|v| v.is_object())
                    .cloned()
                    .unwrap_or_else(|| json!({}))
            } else {
                json!({})
            };
            let request_obj = json!({
                "method": &request.method,
                "path": &request.path,
                "headers": &request.headers,
                "query": &request.query,
                "path_params": &request.path_params,
                "metadata": &request.metadata,
                "body": &request.body,
                "raw_body": request.raw_body.as_deref().unwrap_or(""),
                "form": form_value,
            });
            let ctx = json!({
                "vars": &request.vars,
                "request": request_obj,
                "headers": &request.headers,
                "query": &request.query,
                "path_params": &request.path_params,
                "metadata": &request.metadata,
                "body": &request.body,
            });
            match TemplateEngine::new().render_string(raw, &ctx) {
                Ok(rendered) => Ok(Some(rendered)),
                Err(err) => {
                    let is_undef = err.code == "template.undefined_variable";
                    let wrapped = template_eval_failed(&err.to_string());
                    diagnostics.reasons.push(wrapped.en.clone());
                    diagnostics.errors.push(wrapped);
                    Err(if is_undef {
                        FailedConditionKind::VariableUndefined
                    } else {
                        FailedConditionKind::BadExpr
                    })
                }
            }
        }
        Some(other) => Ok(Some(other.clone())),
        None => Ok(None),
    }
}

fn split_target_group_and_key(target: &str) -> (&'static str, String) {
    if let Some(name) = target.strip_prefix("header:") {
        return ("headers", name.to_owned());
    }
    if let Some(name) = target.strip_prefix("metadata:") {
        return ("headers", name.to_owned());
    }
    if let Some(name) = target.strip_prefix("query:") {
        return ("query", name.to_owned());
    }
    if let Some(name) = target.strip_prefix("path_param:") {
        return ("path", name.to_owned());
    }
    if target == "raw_body" || target == "$raw" {
        return ("body", "$raw".to_owned());
    }
    if let Some(expr) = target.strip_prefix("jsonpath:") {
        let short = expr.strip_prefix("$.").unwrap_or(expr);
        return ("body", short.to_owned());
    }
    if let Some(short) = target.strip_prefix("$.") {
        return ("body", short.to_owned());
    }
    ("body", target.to_owned())
}

fn operator_wire_name(op: MatchOperator) -> &'static str {
    match op {
        MatchOperator::EqualTo => "equalTo",
        MatchOperator::NotEqual => "notEqual",
        MatchOperator::Contains => "contains",
        MatchOperator::NotContains => "notContains",
        MatchOperator::Matches => "matches",
        MatchOperator::Exists => "exists",
        MatchOperator::Absent => "absent",
    }
}

fn evaluate_rule_with_kind(
    request: &MatchRequest,
    rule: &PredicateRule,
) -> (RuleEvalResult, Option<FailedConditionDetail>) {
    let mut diagnostics = MatchDiagnostics::default();
    let (group, key) = split_target_group_and_key(&rule.target);
    let op_name = operator_wire_name(rule.operator).to_owned();

    let Ok(actual) = resolve_target(request, &rule.target, &mut diagnostics) else {
        return (
            RuleEvalResult {
                matched: false,
                diagnostics,
            },
            Some(FailedConditionDetail {
                group: group.to_owned(),
                key,
                operator: op_name,
                kind: FailedConditionKind::BadExpr,
                missing_vars: Vec::new(),
            }),
        );
    };

    let expected = match resolve_expected(request, rule.expected.as_ref(), &mut diagnostics) {
        Ok(val) => val,
        Err(kind) => {
            let missing_vars = if kind == FailedConditionKind::VariableUndefined {
                rule.expected
                    .as_ref()
                    .and_then(Value::as_str)
                    .map(extract_undefined_var_names)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            return (
                RuleEvalResult {
                    matched: false,
                    diagnostics,
                },
                Some(FailedConditionDetail {
                    group: group.to_owned(),
                    key,
                    operator: op_name,
                    kind,
                    missing_vars,
                }),
            );
        }
    };

    let loose_scalars = request.allows_stringly_scalars();
    let prev_errors = diagnostics.errors.len();
    let matched = evaluate_operator_with_options(
        &actual,
        rule.operator,
        expected.as_ref(),
        rule.case_insensitive,
        loose_scalars,
        &mut diagnostics,
    );
    diagnostics.matched = matched;
    diagnostics.reasons.push(format!(
        "rule `{}` {:?} => {}",
        rule.target, rule.operator, matched
    ));

    let failure = if matched {
        None
    } else {
        let kind = if diagnostics.errors.len() > prev_errors {
            FailedConditionKind::BadExpr
        } else if rule.operator == MatchOperator::Absent && actual.is_present() {
            FailedConditionKind::Unexpected
        } else if actual.is_absent() {
            FailedConditionKind::Missing
        } else {
            FailedConditionKind::Mismatch
        };
        Some(FailedConditionDetail {
            group: group.to_owned(),
            key,
            operator: op_name,
            kind,
            missing_vars: Vec::new(),
        })
    };

    (
        RuleEvalResult {
            matched,
            diagnostics,
        },
        failure,
    )
}

/// Evaluates a single [`PredicateRule`] against a [`MatchRequest`].
#[must_use]
pub fn evaluate_rule(request: &MatchRequest, rule: &PredicateRule) -> RuleEvalResult {
    evaluate_rule_with_kind(request, rule).0
}

fn score_stub(candidate: &StubCandidate, passed_count: usize) -> Option<u32> {
    let total = candidate.predicates.len();
    if total == 0 && !candidate.is_default && candidate.had_disabled_predicates {
        return None;
    }
    let passed = if total == 0 {
        true
    } else {
        match candidate.match_mode {
            MatchMode::All => passed_count == total,
            MatchMode::Any => passed_count >= 1,
        }
    };
    if !passed {
        return None;
    }

    if candidate.is_default {
        return Some(0);
    }
    if total == 0 {
        return Some(1);
    }

    let score = match candidate.match_mode {
        MatchMode::All => 1_000_u32.saturating_add(
            u32::try_from(total)
                .unwrap_or(u32::MAX / 10)
                .saturating_mul(10),
        ),
        MatchMode::Any => u32::try_from(passed_count)
            .unwrap_or(u32::MAX / 5)
            .saturating_mul(5),
    };
    Some(score)
}

/// Selects the highest-specificity matching [`StubCandidate`] for `request` and returns a
/// zero-value-leak per-example failure breakdown when no candidate matches.
#[must_use]
pub fn match_stub_detailed(
    candidates: &[StubCandidate],
    request: &MatchRequest,
) -> DetailedStubMatchResult {
    let mut diagnostics = MatchDiagnostics::default();
    let mut hits: Vec<(&StubCandidate, u32)> = Vec::new();
    let mut failed_examples: Vec<ExampleFailureDetail> = Vec::new();
    let mut truncated = false;

    for candidate in candidates {
        let mut passed_count = 0usize;
        let mut cond_failures: Vec<FailedConditionDetail> = Vec::new();
        let mut failed_truncated = false;

        for rule in &candidate.predicates {
            let (res, failure_opt) = evaluate_rule_with_kind(request, rule);
            if res.matched {
                passed_count += 1;
            } else if let Some(detail) = failure_opt {
                if cond_failures.len() < MATCH_DIAG_MAX_CONDITIONS {
                    cond_failures.push(detail);
                } else {
                    failed_truncated = true;
                }
            }
            diagnostics.errors.extend(res.diagnostics.errors);
        }

        if let Some(score) = score_stub(candidate, passed_count) {
            hits.push((candidate, score));
        } else if failed_examples.len() < MATCH_DIAG_MAX_EXAMPLES {
            let reason = if candidate.predicates.is_empty() && candidate.had_disabled_predicates {
                "no_enabled_conditions"
            } else {
                "conditions_failed"
            };
            let mode = match candidate.match_mode {
                MatchMode::All => "all",
                MatchMode::Any => "any",
            };
            failed_examples.push(ExampleFailureDetail {
                example_id: candidate.example_id.clone(),
                name: candidate.name.clone(),
                is_default: candidate.is_default,
                mode: mode.to_owned(),
                reason: reason.to_owned(),
                failed: cond_failures,
                failed_truncated,
            });
        } else {
            truncated = true;
        }
    }

    hits.sort_by(|(a, a_score), (b, b_score)| {
        a.is_default
            .cmp(&b.is_default)
            .then_with(|| b_score.cmp(a_score))
            .then_with(|| a.sort_order.cmp(&b.sort_order))
            .then_with(|| a.name.cmp(&b.name))
    });

    let hit_count = hits.len();
    let Some((winner, score)) = hits.into_iter().next() else {
        diagnostics.reasons.push(format!(
            "no stub matched {} {}",
            request.method, request.path
        ));
        return DetailedStubMatchResult {
            diagnostics,
            failed_examples,
            truncated,
            ..DetailedStubMatchResult::default()
        };
    };

    diagnostics.matched = true;
    diagnostics.matched_example_name = Some(winner.name.clone());
    diagnostics.score = score;
    diagnostics.reasons.push(format!(
        "stub `{}` won (is_default={}, score={}, sort_order={}) among {hit_count} matching candidate(s)",
        winner.name, winner.is_default, score, winner.sort_order
    ));

    DetailedStubMatchResult {
        matched: true,
        stub_name: Some(winner.name.clone()),
        stub_example_id: winner.example_id.clone(),
        is_default: winner.is_default,
        diagnostics,
        failed_examples: Vec::new(),
        truncated: false,
    }
}

/// Selects the highest-specificity matching [`StubCandidate`] for `request`.
///
/// Specificity ordering: `!is_default DESC -> score DESC -> sort_order ASC -> name ASC`.
/// `MatchMode::All` with `k >= 1` passing predicates scores `1000 + k * 10`;
/// `MatchMode::Any` with `m >= 1` passing predicates scores `m * 5`;
/// empty non-default stubs score `1` (unless all rules were explicitly disabled); default stubs score `0`.
#[must_use]
pub fn match_stub(candidates: &[StubCandidate], request: &MatchRequest) -> StubMatchResult {
    let detailed = match_stub_detailed(candidates, request);
    StubMatchResult {
        matched: detailed.matched,
        stub_name: detailed.stub_name,
        is_default: detailed.is_default,
        diagnostics: detailed.diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn golden_operators_cover_all_seven_operators() {
        let res_eq = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"currency": "CNY"})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.currency".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("CNY")),
                case_insensitive: false,
            },
        );
        assert!(res_eq.matched);

        let res_neq = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"status": "PAID"})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.status".to_owned(),
                operator: MatchOperator::NotEqual,
                expected: Some(json!("CANCELLED")),
                case_insensitive: false,
            },
        );
        assert!(res_neq.matched);

        let mut headers = BTreeMap::new();
        headers.insert("User-Agent".to_owned(), "SimMock-Runner/0.1".to_owned());
        let res_contains = evaluate_rule(
            &MatchRequest {
                headers,
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "header:user-agent".to_owned(),
                operator: MatchOperator::Contains,
                expected: Some(json!("SimMock")),
                case_insensitive: false,
            },
        );
        assert!(res_contains.matched);

        let res_not_contains = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"note": "smoke test payload"})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.note".to_owned(),
                operator: MatchOperator::NotContains,
                expected: Some(json!("test")),
                case_insensitive: false,
            },
        );
        assert!(!res_not_contains.matched);

        let res_matches = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"order_no": "ORD-202612"})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.order_no".to_owned(),
                operator: MatchOperator::Matches,
                expected: Some(json!("^ORD-[0-9]{6}$")),
                case_insensitive: false,
            },
        );
        assert!(res_matches.matched);

        let res_bad_regex = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"order_no": "ORD-202612"})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.order_no".to_owned(),
                operator: MatchOperator::Matches,
                expected: Some(json!("^ORD-[0-9")),
                case_insensitive: false,
            },
        );
        assert!(!res_bad_regex.matched);
        assert_eq!(res_bad_regex.diagnostics.errors.len(), 1);
        assert_eq!(
            res_bad_regex.diagnostics.errors[0].code,
            "matcher.invalid_regex"
        );

        let res_exists = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"trace_id": "abc"})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.trace_id".to_owned(),
                operator: MatchOperator::Exists,
                expected: None,
                case_insensitive: false,
            },
        );
        assert!(res_exists.matched);

        let res_absent = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"amount": 99})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.debug_token".to_owned(),
                operator: MatchOperator::Absent,
                expected: None,
                case_insensitive: false,
            },
        );
        assert!(res_absent.matched);
    }

    #[test]
    fn numeric_equality_and_string_strictness() {
        let mut diag = MatchDiagnostics::default();
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!(10))),
            MatchOperator::EqualTo,
            Some(&json!(10.0)),
            &mut diag,
        ));
        assert!(!evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!("99.5"))),
            MatchOperator::EqualTo,
            Some(&json!(99.5)),
            &mut diag,
        ));
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!("99.5"))),
            MatchOperator::NotEqual,
            Some(&json!(99.5)),
            &mut diag,
        ));
        assert!(!evaluate_operator(
            &JsonPathResult::Absent,
            MatchOperator::NotEqual,
            Some(&json!("ANY")),
            &mut diag,
        ));
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(Value::Null)),
            MatchOperator::Exists,
            None,
            &mut diag,
        ));
        assert!(!evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!(9_007_199_254_740_993_i64))),
            MatchOperator::EqualTo,
            Some(&json!(9_007_199_254_740_992.0_f64)),
            &mut diag,
        ));
        assert!(!evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!(Value::Null))),
            MatchOperator::Absent,
            None,
            &mut diag,
        ));
    }

    #[test]
    fn contains_and_not_contains_across_string_array_and_object() {
        let mut diag = MatchDiagnostics::default();
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!([1, 2, 3]))),
            MatchOperator::Contains,
            Some(&json!(2.0)),
            &mut diag,
        ));
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!([1, 2, 3]))),
            MatchOperator::NotContains,
            Some(&json!(4)),
            &mut diag,
        ));
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!({"a": 1, "b": 2}))),
            MatchOperator::Contains,
            Some(&json!("a")),
            &mut diag,
        ));
        assert!(evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!({"a": 1, "b": 2}))),
            MatchOperator::Contains,
            Some(&json!({"a": 1.0})),
            &mut diag,
        ));
        assert!(!evaluate_operator(
            &JsonPathResult::Present(Cow::Owned(json!(42))),
            MatchOperator::NotContains,
            Some(&json!("4")),
            &mut diag,
        ));
    }

    #[test]
    fn target_prefixes_resolve_all_protocol_fields() {
        let mut req = MatchRequest {
            method: "POST".to_owned(),
            path: "/orders/42".to_owned(),
            body: Some(json!({"items": [{"id": "sku-1"}]})),
            status: Some(201),
            grpc_status: Some("OK".to_owned()),
            ..MatchRequest::default()
        };
        req.headers.insert("X-Trace".to_owned(), "t-1".to_owned());
        req.metadata.insert("X-Meta".to_owned(), "m-1".to_owned());
        req.query.insert("dry".to_owned(), "true".to_owned());
        req.path_params.insert("id".to_owned(), "42".to_owned());

        for (target, expected) in [
            ("header:x-trace", json!("t-1")),
            ("metadata:x-meta", json!("m-1")),
            ("query:dry", json!("true")),
            ("path_param:id", json!("42")),
            ("method", json!("POST")),
            ("path", json!("/orders/42")),
            ("status", json!(201)),
            ("grpc_status", json!("OK")),
            ("$.items[0].id", json!("sku-1")),
            ("body", json!({"items": [{"id": "sku-1"}]})),
        ] {
            let res = evaluate_rule(
                &req,
                &PredicateRule {
                    target: target.to_owned(),
                    operator: MatchOperator::EqualTo,
                    expected: Some(expected),
                    case_insensitive: false,
                },
            );
            assert!(res.matched, "target `{target}` failed: {res:?}");
        }

        // query and path_param remain case-sensitive while header and metadata are case-insensitive.
        assert!(
            !evaluate_rule(
                &req,
                &PredicateRule {
                    target: "query:DRY".to_owned(),
                    operator: MatchOperator::Exists,
                    expected: None,
                    case_insensitive: false,
                },
            )
            .matched
        );
    }

    #[test]
    fn dynamic_vars_and_undefined_template_error() {
        let mut req = MatchRequest::default();
        req.headers
            .insert("X-Tenant-Id".to_owned(), "tenant-alpha".to_owned());
        req.vars
            .insert("expected_tenant".to_owned(), json!("tenant-alpha"));
        req.vars.insert("expected_count".to_owned(), json!(10));
        req.body = Some(json!({"count": 10.0}));

        let res = evaluate_rule(
            &req,
            &PredicateRule {
                target: "header:x-tenant-id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("${vars.expected_tenant}")),
                case_insensitive: false,
            },
        );
        assert!(res.matched);
        assert!(res.diagnostics.errors.is_empty());

        let num_res = evaluate_rule(
            &req,
            &PredicateRule {
                target: "jsonpath:$.count".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("${vars.expected_count}")),
                case_insensitive: false,
            },
        );
        assert!(num_res.matched);

        let err_res = evaluate_rule(
            &req,
            &PredicateRule {
                target: "header:x-tenant-id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("${vars.missing_var}")),
                case_insensitive: false,
            },
        );
        assert!(!err_res.matched);
        assert_eq!(err_res.diagnostics.errors.len(), 1);
        assert_eq!(
            err_res.diagnostics.errors[0].code,
            "matcher.template_eval_failed"
        );
    }

    #[test]
    fn golden_stub_specificity_all_beats_any_and_default_ranks_last() {
        let stub_all = StubCandidate::from_maps(
            "stub_all",
            MatchMode::All,
            false,
            10,
            Some(&BTreeMap::from([("x-tenant".to_owned(), json!("acme"))])),
            Some(&BTreeMap::from([("dry".to_owned(), json!("true"))])),
            None,
            None,
        );
        let stub_any = StubCandidate::from_maps(
            "stub_any",
            MatchMode::Any,
            false,
            0,
            Some(&BTreeMap::from([("x-tenant".to_owned(), json!("acme"))])),
            Some(&BTreeMap::from([("dry".to_owned(), json!("false"))])),
            None,
            None,
        );
        let stub_empty = StubCandidate::new("stub_empty", MatchMode::All);
        let mut stub_default = StubCandidate::new("stub_default", MatchMode::All);
        stub_default.is_default = true;

        let req = MatchRequest {
            headers: BTreeMap::from([("X-Tenant".to_owned(), "acme".to_owned())]),
            query: BTreeMap::from([("dry".to_owned(), "true".to_owned())]),
            ..MatchRequest::default()
        };

        let winner = match_stub(
            &[
                stub_default.clone(),
                stub_empty.clone(),
                stub_any.clone(),
                stub_all,
            ],
            &req,
        );
        assert!(winner.matched);
        assert_eq!(winner.stub_name.as_deref(), Some("stub_all"));
        assert!(!winner.is_default);
        assert_eq!(winner.diagnostics.score, 1020);

        let req_any_only = MatchRequest {
            headers: BTreeMap::from([("X-Tenant".to_owned(), "acme".to_owned())]),
            query: BTreeMap::from([("dry".to_owned(), "other".to_owned())]),
            ..MatchRequest::default()
        };
        let winner_any = match_stub(
            &[stub_default.clone(), stub_empty.clone(), stub_any],
            &req_any_only,
        );
        assert_eq!(winner_any.stub_name.as_deref(), Some("stub_any"));
        assert_eq!(winner_any.diagnostics.score, 5);

        let winner_empty = match_stub(
            &[stub_default.clone(), stub_empty],
            &MatchRequest::default(),
        );
        assert_eq!(winner_empty.stub_name.as_deref(), Some("stub_empty"));
        assert!(!winner_empty.is_default);
        assert_eq!(winner_empty.diagnostics.score, 1);

        let winner_default = match_stub(&[stub_default], &MatchRequest::default());
        assert!(winner_default.matched);
        assert_eq!(winner_default.stub_name.as_deref(), Some("stub_default"));
        assert!(winner_default.is_default);
        assert_eq!(winner_default.diagnostics.score, 0);
    }

    #[test]
    fn stub_tie_breakers_and_operator_object_maps() {
        let a = StubCandidate {
            example_id: None,
            name: "b-stub".to_owned(),
            match_mode: MatchMode::All,
            is_default: false,
            sort_order: 2,
            had_disabled_predicates: false,
            predicates: vec![],
        };
        let b = StubCandidate {
            example_id: None,
            name: "a-stub".to_owned(),
            match_mode: MatchMode::All,
            is_default: false,
            sort_order: 1,
            had_disabled_predicates: false,
            predicates: vec![],
        };
        let res = match_stub(&[a, b], &MatchRequest::default());
        assert_eq!(res.stub_name.as_deref(), Some("a-stub"));

        let c1 = StubCandidate::from_maps(
            "z-name",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "order_no".to_owned(),
                json!({"operator": "matches", "value": "^ORD-"}),
            )])),
        );
        let c2 = StubCandidate::from_maps(
            "a-name",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "order_no".to_owned(),
                json!({"contains": "ORD"}),
            )])),
        );
        let req = MatchRequest {
            body: Some(json!({"order_no": "ORD-123"})),
            ..MatchRequest::default()
        };
        let tied = match_stub(&[c1, c2], &req);
        assert_eq!(tied.stub_name.as_deref(), Some("a-name"));
        assert_eq!(tied.diagnostics.score, 1010);

        // Partial match in All mode and zero match in Any mode must fail.
        let req_miss = MatchRequest {
            body: Some(json!({"order_no": "XYZ-999"})),
            ..MatchRequest::default()
        };
        let all_miss = StubCandidate::from_maps(
            "all-miss",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([
                ("order_no".to_owned(), json!({"contains": "XYZ"})),
                ("missing".to_owned(), json!({"exists": true})),
            ])),
        );
        let any_miss = StubCandidate::from_maps(
            "any-miss",
            MatchMode::Any,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "order_no".to_owned(),
                json!({"contains": "ORD"}),
            )])),
        );
        let no_match = match_stub(&[all_miss, any_miss], &req_miss);
        assert!(!no_match.matched);
        assert_eq!(no_match.stub_name, None);

        // Wildcard JSONPath combined with `contains` operator.
        let wildcard_rule = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"items": [{"id": 1}, {"id": 2}]})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$.items[*].id".to_owned(),
                operator: MatchOperator::Contains,
                expected: Some(json!(2.0)),
                case_insensitive: false,
            },
        );
        assert!(wildcard_rule.matched);
    }

    #[test]
    fn invalid_jsonpath_in_rule_records_diagnostic_without_panic() {
        let res = evaluate_rule(
            &MatchRequest {
                body: Some(json!({"a": 1})),
                ..MatchRequest::default()
            },
            &PredicateRule {
                target: "jsonpath:$..[".to_owned(),
                operator: MatchOperator::Exists,
                expected: None,
                case_insensitive: false,
            },
        );
        assert!(!res.matched);
        assert_eq!(res.diagnostics.errors.len(), 1);
        assert_eq!(res.diagnostics.errors[0].code, "matcher.invalid_jsonpath");

        let res_no_body = evaluate_rule(
            &MatchRequest::default(),
            &PredicateRule {
                target: "jsonpath:$..[".to_owned(),
                operator: MatchOperator::Absent,
                expected: None,
                case_insensitive: false,
            },
        );
        assert!(!res_no_body.matched);
        assert_eq!(res_no_body.diagnostics.errors.len(), 1);
        assert_eq!(
            res_no_body.diagnostics.errors[0].code,
            "matcher.invalid_jsonpath"
        );
    }

    #[test]
    fn multiformat_shorthand_raw_case_insensitive_disabled_and_detailed_diag() {
        // 1. x-www-form-urlencoded + loose scalar + shorthand path
        let form_headers = BTreeMap::from([(
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        )]);
        let parsed_form = simmock_template::parse_request_body(
            &form_headers,
            b"requisitionNo=RK202405000&count=5",
        );
        let req = MatchRequest {
            method: "POST".to_owned(),
            path: "/wms/physical-id/query".to_owned(),
            headers: form_headers,
            ..MatchRequest::default()
        }
        .with_parsed_body(&parsed_form);

        let stub_form = StubCandidate::from_maps(
            "form-hit",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([
                (
                    "requisitionNo".to_owned(),
                    json!({"operator": "equalTo", "value": "rk202405000", "caseInsensitive": true}),
                ),
                (
                    "count".to_owned(),
                    json!({"operator": "equalTo", "value": 5}),
                ),
            ])),
        );
        assert!(match_stub(&[stub_form], &req).matched);

        // 2. multipart/form-data text + file metadata
        let mp_headers = BTreeMap::from([(
            "Content-Type".to_owned(),
            "multipart/form-data; boundary=xyz".to_owned(),
        )]);
        let mp_body = "--xyz\r\nContent-Disposition: form-data; name=\"order\"; \r\n\r\nSO-1\r\n--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf\r\n\r\nPDFBYTES\r\n--xyz--\r\n";
        let parsed_mp = simmock_template::parse_request_body(&mp_headers, mp_body.as_bytes());
        let mp_req = MatchRequest {
            method: "POST".to_owned(),
            path: "/upload".to_owned(),
            headers: mp_headers,
            ..MatchRequest::default()
        }
        .with_parsed_body(&parsed_mp);
        let mp_stub = StubCandidate::from_maps(
            "mp-hit",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([
                ("order".to_owned(), json!("SO-1")),
                ("file.filename".to_owned(), json!("a.pdf")),
            ])),
        );
        assert!(match_stub(&[mp_stub], &mp_req).matched);

        // 3. $raw matching on plain text
        let text_headers = BTreeMap::from([("Content-Type".to_owned(), "text/plain".to_owned())]);
        let parsed_text =
            simmock_template::parse_request_body(&text_headers, b"2026 ERROR something failed");
        let text_req = MatchRequest::default().with_parsed_body(&parsed_text);
        let raw_stub = StubCandidate::from_maps(
            "raw-hit",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "$raw".to_owned(),
                json!({"operator": "contains", "value": "error", "caseInsensitive": true}),
            )])),
        );
        assert!(match_stub(&[raw_stub], &text_req).matched);

        // 4. All rules disabled on non-default stub must not match, and detailed diag leaks no values.
        let disabled_stub = StubCandidate::from_maps(
            "all-disabled",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "secretField".to_owned(),
                json!({"operator": "equalTo", "value": "TOP_SECRET_999", "enabled": false}),
            )])),
        )
        .with_example_id("11111111-1111-1111-1111-111111111111");
        let mismatch_stub = StubCandidate::from_maps(
            "wrong-val",
            MatchMode::All,
            false,
            1,
            Some(&BTreeMap::from([(
                "X-Token".to_owned(),
                json!({"operator": "equalTo", "value": "EXP_SECRET"}),
            )])),
            None,
            None,
            Some(&BTreeMap::from([(
                "requisitionNo".to_owned(),
                json!({"operator": "equalTo", "value": "OTHER_SECRET"}),
            )])),
        )
        .with_example_id("22222222-2222-2222-2222-222222222222");

        let detailed = match_stub_detailed(&[disabled_stub, mismatch_stub], &req);
        assert!(!detailed.matched);
        assert_eq!(detailed.failed_examples.len(), 2);
        assert_eq!(detailed.failed_examples[0].reason, "no_enabled_conditions");
        assert_eq!(detailed.failed_examples[1].reason, "conditions_failed");
        assert_eq!(
            detailed.failed_examples[1].failed[0].kind,
            FailedConditionKind::Missing
        );
        assert_eq!(
            detailed.failed_examples[1].failed[1].kind,
            FailedConditionKind::Mismatch
        );
        let serialized = serde_json::to_string(&detailed).expect("serialize");
        assert!(!serialized.contains("EXP_SECRET"));
        assert!(!serialized.contains("OTHER_SECRET"));
        assert!(!serialized.contains("RK202405000"));
        assert!(!serialized.contains("TOP_SECRET_999"));
    }

    #[test]
    fn xml_shorthand_attr_and_text_paths_match() {
        let xml_headers =
            BTreeMap::from([("Content-Type".to_owned(), "application/xml".to_owned())]);
        let parsed = simmock_template::parse_request_body(
            &xml_headers,
            br#"<order><item sku="S1">widget</item><item sku="S2">gadget</item></order>"#,
        );
        let req = MatchRequest::default().with_parsed_body(&parsed);
        let stub = StubCandidate::from_maps(
            "xml-hit",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([
                ("order.item[0].@sku".to_owned(), json!("S1")),
                ("order.item[1].#text".to_owned(), json!("gadget")),
            ])),
        );
        assert!(match_stub(&[stub], &req).matched);
    }

    #[test]
    fn dot_shorthand_json_and_regex_case_insensitive_match() {
        let req = MatchRequest {
            body: Some(json!({"user": {"name": "Alice"}})),
            ..MatchRequest::default()
        };
        let stub = StubCandidate::from_maps(
            "dot-hit",
            MatchMode::All,
            false,
            0,
            None,
            None,
            None,
            Some(&BTreeMap::from([(
                "user.name".to_owned(),
                json!({"operator": "matches", "value": "^alice$", "caseInsensitive": true}),
            )])),
        );
        assert!(match_stub(&[stub], &req).matched);
    }

    #[test]
    fn variable_undefined_is_classified_without_value_leak() {
        let stub = StubCandidate::from_maps(
            "var-miss",
            MatchMode::All,
            false,
            0,
            Some(&BTreeMap::from([(
                "X-Tag".to_owned(),
                json!({"operator": "equalTo", "value": "${vars.global.api_tag}"}),
            )])),
            None,
            None,
            None,
        );
        let req = MatchRequest {
            headers: BTreeMap::from([("X-Tag".to_owned(), "secret-actual".to_owned())]),
            ..MatchRequest::default()
        };
        let detailed = match_stub_detailed(&[stub], &req);
        assert!(!detailed.matched);
        let cond = &detailed.failed_examples[0].failed[0];
        assert_eq!(cond.kind, FailedConditionKind::VariableUndefined);
        assert_eq!(cond.missing_vars, vec!["vars.global.api_tag"]);
        assert!(!serde_json::to_string(&detailed)
            .expect("json")
            .contains("secret-actual"));
    }

    #[test]
    fn match_conditions_support_cross_field_request_and_deterministic_functions() {
        let req = MatchRequest {
            method: "POST".to_owned(),
            path: "/orders".to_owned(),
            headers: BTreeMap::from([
                ("X-Order-Id".to_owned(), "ord-42".to_owned()),
                (
                    "X-Sign".to_owned(),
                    "06e5f5a5719843462520e374010c3df8".to_owned(),
                ),
            ]),
            body: Some(json!({ "orderId": "ord-42", "id": "42" })),
            vars: BTreeMap::from([(
                "global".to_owned(),
                json!({ "secret": "k1" }),
            )]),
            ..MatchRequest::default()
        };

        let expected_md5 = TemplateEngine::new()
            .render_text(
                "${md5(request.body.id + vars.global.secret)}",
                &json!({
                    "request": { "body": { "id": "42" } },
                    "vars": { "global": { "secret": "k1" } }
                }),
            )
            .expect("md5");
        let mut req = req;
        req.headers.insert("X-Sign".to_owned(), expected_md5);

        let stub_ok = StubCandidate::from_maps(
            "cross-field-hit",
            MatchMode::All,
            false,
            0,
            Some(&BTreeMap::from([
                (
                    "X-Order-Id".to_owned(),
                    json!({"operator": "equalTo", "value": "${request.body.orderId}"}),
                ),
                (
                    "X-Sign".to_owned(),
                    json!({"operator": "equalTo", "value": "${md5(request.body.id + vars.global.secret)}"}),
                ),
            ])),
            None,
            None,
            None,
        );
        assert!(match_stub(&[stub_ok], &req).matched);

        let mut req_mismatch = req.clone();
        req_mismatch
            .headers
            .insert("X-Order-Id".to_owned(), "ord-99".to_owned());
        let stub_mismatch = StubCandidate::from_maps(
            "cross-field-miss",
            MatchMode::All,
            false,
            0,
            Some(&BTreeMap::from([(
                "X-Order-Id".to_owned(),
                json!({"operator": "equalTo", "value": "${request.body.orderId}"}),
            )])),
            None,
            None,
            None,
        );
        assert!(!match_stub(&[stub_mismatch], &req_mismatch).matched);

        let stub_undef = StubCandidate::from_maps(
            "req-undef",
            MatchMode::All,
            false,
            0,
            Some(&BTreeMap::from([(
                "X-Order-Id".to_owned(),
                json!({"operator": "equalTo", "value": "${request.body.missing}"}),
            )])),
            None,
            None,
            None,
        );
        let detailed_undef = match_stub_detailed(&[stub_undef], &req);
        assert!(!detailed_undef.matched);
        let cond_undef = &detailed_undef.failed_examples[0].failed[0];
        assert_eq!(cond_undef.kind, FailedConditionKind::VariableUndefined);
        assert!(
            detailed_undef
                .diagnostics
                .errors
                .iter()
                .any(|e| e.en.contains("request.body.missing")),
            "expected request.body.missing in diagnostics: {:?}",
            detailed_undef.diagnostics.errors
        );

        let stub_http = StubCandidate::from_maps(
            "http-disallowed",
            MatchMode::All,
            false,
            0,
            Some(&BTreeMap::from([(
                "X-Order-Id".to_owned(),
                json!({"operator": "equalTo", "value": "${http_get('https://example.com')}"}),
            )])),
            None,
            None,
            None,
        );
        let detailed_http = match_stub_detailed(&[stub_http], &req);
        assert!(!detailed_http.matched);
        assert_eq!(
            detailed_http.failed_examples[0].failed[0].kind,
            FailedConditionKind::BadExpr
        );
    }
}
