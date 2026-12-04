//! Seven predicate operators, dynamic `${vars.*}` expectation evaluation, and stub specificity scoring.

use std::borrow::Cow;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use simmock_template::TemplateEngine;

use crate::error::{compile_linear_regex, invalid_regex, template_eval_failed};
use crate::jsonpath::{eval_jsonpath, validate_jsonpath, JsonPathResult};
use crate::{MatchDiagnostics, MatchMode, MatchOperator};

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
    /// Optional HTTP status code (for response assertions).
    pub status: Option<u16>,
    /// Optional gRPC status code (e.g. `"OK"`).
    pub grpc_status: Option<String>,
    /// Dynamic template variables exposed as `${vars.*}`.
    pub vars: BTreeMap<String, Value>,
}

/// Single predicate rule comparing an extracted request target against an expected operand.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PredicateRule {
    /// Extraction target (e.g. `"jsonpath:$.currency"`, `"header:x-tenant"`, `"status"`).
    pub target: String,
    /// Comparison operator.
    pub operator: MatchOperator,
    /// Expected operand (optional for `exists` / `absent`).
    #[serde(default)]
    pub expected: Option<Value>,
}

/// Candidate mock stub competing to handle a matched route.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StubCandidate {
    /// Stub identifier or example name.
    pub name: String,
    /// Logical combinator across `predicates`.
    pub match_mode: MatchMode,
    /// Whether this stub is the fallback default stub.
    pub is_default: bool,
    /// Tie-breaker when specificity scores are equal (lower wins).
    pub sort_order: i32,
    /// Predicate rules evaluated against the incoming request.
    pub predicates: Vec<PredicateRule>,
}

impl StubCandidate {
    /// Creates a new non-default [`StubCandidate`] with the given `name` and `match_mode`.
    #[must_use]
    pub fn new(name: impl Into<String>, match_mode: MatchMode) -> Self {
        Self {
            name: name.into(),
            match_mode,
            is_default: false,
            sort_order: 0,
            predicates: Vec::new(),
        }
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
            name: name.into(),
            match_mode,
            is_default,
            sort_order,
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
                self.predicates
                    .push(rule_from_map_entry(format!("header:{k}"), v));
            }
        }
        if let Some(query) = match_query {
            for (k, v) in query {
                self.predicates
                    .push(rule_from_map_entry(format!("query:{k}"), v));
            }
        }
        if let Some(params) = match_path_params {
            for (k, v) in params {
                self.predicates
                    .push(rule_from_map_entry(format!("path_param:{k}"), v));
            }
        }
        if let Some(body) = match_body {
            for (k, v) in body {
                let target = if k.starts_with("jsonpath:") {
                    k.clone()
                } else if k.starts_with('$') {
                    format!("jsonpath:{k}")
                } else if k
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    && !k.is_empty()
                {
                    format!("jsonpath:$.{k}")
                } else {
                    let escaped = k.replace('\\', "\\\\").replace('\'', "\\'");
                    format!("jsonpath:$['{escaped}']")
                };
                self.predicates.push(rule_from_map_entry(target, v));
            }
        }
        self
    }
}

fn rule_from_map_entry(target: String, spec: &Value) -> PredicateRule {
    if let Value::Object(obj) = spec {
        if let Some(op_val) = obj.get("operator") {
            if let Ok(operator) = serde_json::from_value::<MatchOperator>(op_val.clone()) {
                let expected = obj.get("expected").or_else(|| obj.get("value")).cloned();
                return PredicateRule {
                    target,
                    operator,
                    expected,
                };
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
                    return PredicateRule {
                        target,
                        operator,
                        expected,
                    };
                }
            }
        }
    }

    PredicateRule {
        target,
        operator: MatchOperator::EqualTo,
        expected: Some(spec.clone()),
    }
}

/// Outcome of evaluating a single [`PredicateRule`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct RuleEvalResult {
    /// Whether the predicate passed.
    pub matched: bool,
    /// Diagnostics collected during evaluation.
    pub diagnostics: MatchDiagnostics,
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

fn json_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(ab), Value::Bool(bb)) => ab == bb,
        (Value::Number(an), Value::Number(bn)) => numbers_equal(an, bn),
        (Value::String(as_), Value::String(bs)) => as_ == bs,
        (Value::Array(aa), Value::Array(ba)) => {
            aa.len() == ba.len() && aa.iter().zip(ba.iter()).all(|(x, y)| json_equal(x, y))
        }
        (Value::Object(ao), Value::Object(bo)) => {
            ao.len() == bo.len()
                && ao
                    .iter()
                    .all(|(k, v)| bo.get(k).is_some_and(|bv| json_equal(v, bv)))
        }
        _ => false,
    }
}

fn value_contains(actual: &Value, expected: &Value) -> Option<bool> {
    match (actual, expected) {
        (Value::String(haystack), Value::String(needle)) => {
            Some(haystack.contains(needle.as_str()))
        }
        (Value::Array(items), needle) => Some(items.iter().any(|item| json_equal(item, needle))),
        (Value::Object(map), Value::String(key)) => Some(map.contains_key(key)),
        (Value::Object(map), Value::Object(sub)) => Some(
            sub.iter()
                .all(|(k, v)| map.get(k).is_some_and(|av| json_equal(av, v))),
        ),
        _ => None,
    }
}

/// Evaluates a [`MatchOperator`] against a resolved target value and optional expected operand.
pub fn evaluate_operator(
    actual: &JsonPathResult<'_>,
    operator: MatchOperator,
    expected: Option<&Value>,
    diagnostics: &mut MatchDiagnostics,
) -> bool {
    match operator {
        MatchOperator::Exists => actual.is_present(),
        MatchOperator::Absent => actual.is_absent(),
        MatchOperator::EqualTo => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => json_equal(act, exp),
            _ => false,
        },
        MatchOperator::NotEqual => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => !json_equal(act, exp),
            _ => false,
        },
        MatchOperator::Contains => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => value_contains(act, exp).unwrap_or(false),
            _ => false,
        },
        MatchOperator::NotContains => match (actual.as_value(), expected) {
            (Some(act), Some(exp)) => value_contains(act, exp).is_some_and(|hit| !hit),
            _ => false,
        },
        MatchOperator::Matches => {
            let Some(Value::String(pattern)) = expected else {
                let err = invalid_regex("", "matches operator requires a string regex pattern");
                diagnostics.reasons.push(err.en.clone());
                diagnostics.errors.push(err);
                return false;
            };
            let re = match compile_linear_regex(pattern) {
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

fn resolve_expected(
    request: &MatchRequest,
    expected: Option<&Value>,
    diagnostics: &mut MatchDiagnostics,
) -> Result<Option<Value>, ()> {
    match expected {
        Some(Value::String(raw)) if raw.contains("${") => {
            let ctx = json!({
                "vars": &request.vars,
                "headers": &request.headers,
                "query": &request.query,
                "path_params": &request.path_params,
                "metadata": &request.metadata,
                "body": &request.body,
            });
            match TemplateEngine::new().render_string(raw, &ctx) {
                Ok(rendered) => Ok(Some(rendered)),
                Err(err) => {
                    let wrapped = template_eval_failed(&err.to_string());
                    diagnostics.reasons.push(wrapped.en.clone());
                    diagnostics.errors.push(wrapped);
                    Err(())
                }
            }
        }
        Some(other) => Ok(Some(other.clone())),
        None => Ok(None),
    }
}

/// Evaluates a single [`PredicateRule`] against a [`MatchRequest`].
#[must_use]
pub fn evaluate_rule(request: &MatchRequest, rule: &PredicateRule) -> RuleEvalResult {
    let mut diagnostics = MatchDiagnostics::default();
    let Ok(actual) = resolve_target(request, &rule.target, &mut diagnostics) else {
        return RuleEvalResult {
            matched: false,
            diagnostics,
        };
    };
    let Ok(expected) = resolve_expected(request, rule.expected.as_ref(), &mut diagnostics) else {
        return RuleEvalResult {
            matched: false,
            diagnostics,
        };
    };

    let matched = evaluate_operator(&actual, rule.operator, expected.as_ref(), &mut diagnostics);
    diagnostics.matched = matched;
    diagnostics.reasons.push(format!(
        "rule `{}` {:?} => {}",
        rule.target, rule.operator, matched
    ));

    RuleEvalResult {
        matched,
        diagnostics,
    }
}

fn score_stub(candidate: &StubCandidate, passed_count: usize) -> Option<u32> {
    let total = candidate.predicates.len();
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

/// Selects the highest-specificity matching [`StubCandidate`] for `request`.
///
/// Specificity ordering: `!is_default DESC -> score DESC -> sort_order ASC -> name ASC`.
/// `MatchMode::All` with `k >= 1` passing predicates scores `1000 + k * 10`;
/// `MatchMode::Any` with `m >= 1` passing predicates scores `m * 5`;
/// empty non-default stubs score `1`; default stubs score `0`.
#[must_use]
pub fn match_stub(candidates: &[StubCandidate], request: &MatchRequest) -> StubMatchResult {
    let mut diagnostics = MatchDiagnostics::default();
    let mut hits: Vec<(&StubCandidate, u32)> = Vec::new();

    for candidate in candidates {
        let mut passed_count = 0usize;
        for rule in &candidate.predicates {
            let res = evaluate_rule(request, rule);
            if res.matched {
                passed_count += 1;
            }
            diagnostics.errors.extend(res.diagnostics.errors);
        }

        if let Some(score) = score_stub(candidate, passed_count) {
            hits.push((candidate, score));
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
        return StubMatchResult {
            diagnostics,
            ..StubMatchResult::default()
        };
    };

    diagnostics.matched = true;
    diagnostics.matched_example_name = Some(winner.name.clone());
    diagnostics.score = score;
    diagnostics.reasons.push(format!(
        "stub `{}` won (is_default={}, score={}, sort_order={}) among {hit_count} matching candidate(s)",
        winner.name, winner.is_default, score, winner.sort_order
    ));

    StubMatchResult {
        matched: true,
        stub_name: Some(winner.name.clone()),
        is_default: winner.is_default,
        diagnostics,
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
            },
        );
        assert!(num_res.matched);

        let err_res = evaluate_rule(
            &req,
            &PredicateRule {
                target: "header:x-tenant-id".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("${vars.missing_var}")),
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
            name: "b-stub".to_owned(),
            match_mode: MatchMode::All,
            is_default: false,
            sort_order: 2,
            predicates: vec![],
        };
        let b = StubCandidate {
            name: "a-stub".to_owned(),
            match_mode: MatchMode::All,
            is_default: false,
            sort_order: 1,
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
            },
        );
        assert!(!res_no_body.matched);
        assert_eq!(res_no_body.diagnostics.errors.len(), 1);
        assert_eq!(
            res_no_body.diagnostics.errors[0].code,
            "matcher.invalid_jsonpath"
        );
    }
}
