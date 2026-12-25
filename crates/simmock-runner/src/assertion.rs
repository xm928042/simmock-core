//! Response variable extraction and declarative assertion engine for SimMock scenarios.

use std::borrow::Cow;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use simmock_matcher::{
    compile_linear_regex, eval_jsonpath, evaluate_operator, lookup_case_insensitive,
    JsonPathResult, MatchDiagnostics, MatchOperator,
};
use simmock_protocol::{AssertionSpec, ExtractRuleSpec};
use simmock_template::TemplateEngine;

use crate::error::{self, BilingualError};

/// Protocol-normalized snapshot of a step response used by extractors and assertions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StepResponseView {
    /// HTTP status code (when applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Numeric gRPC status code (when applicable; `0` = OK).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_status: Option<i32>,
    /// Measured end-to-end step latency in milliseconds.
    #[serde(default)]
    pub latency_ms: f64,
    /// Response headers or metadata (queried case-insensitively).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Raw UTF-8 response body text.
    #[serde(default)]
    pub body_text: String,
    /// Pre-parsed JSON response body, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_json: Option<Value>,
}

/// Evaluation result of a single declarative [`AssertionSpec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssertionOutcome {
    /// Evaluated target selector (e.g. `"status"`, `"jsonpath:$.id"`, `"header:x-req-id"`).
    pub target: String,
    /// Comparison operator evaluated.
    pub operator: MatchOperator,
    /// Rendered expected operand (`None` when omitted, such as for `exists`/`absent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    /// Resolved actual value (`None` when target is absent; `Some(Value::Null)` when present null).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<Value>,
    /// Whether the assertion passed.
    pub passed: bool,
    /// Chinese human-readable explanation.
    pub message_zh: String,
    /// Pure ASCII English human-readable explanation.
    pub message_en: String,
}

impl StepResponseView {
    /// Returns the pre-parsed JSON body when present, or attempts to parse `body_text` as JSON.
    #[must_use]
    pub fn body_json_or_parsed(&self) -> Option<Cow<'_, Value>> {
        if let Some(doc) = &self.body_json {
            return Some(Cow::Borrowed(doc));
        }
        let trimmed = self.body_text.trim();
        if trimmed.is_empty() {
            return None;
        }
        serde_json::from_str::<Value>(trimmed).ok().map(Cow::Owned)
    }
}

/// Evaluates response variable extraction rules against a [`StepResponseView`].
///
/// Supported sources (case-insensitive): `jsonpath`, `header`, `regex`, `status` (`status_code`),
/// `grpc_status`, `body`, `latency_ms`.
///
/// # Errors
///
/// Returns a [`BilingualError`] on empty variable names, unknown extraction sources, malformed
/// JSONPath expressions, or invalid/ReDoS-unsafe regular expressions.
pub fn evaluate_extract_rules(
    rules: &[ExtractRuleSpec],
    response: &StepResponseView,
) -> Result<BTreeMap<String, Value>, BilingualError> {
    let mut extracted = BTreeMap::new();
    let mut cached_json: Option<Option<Cow<'_, Value>>> = None;

    for rule in rules {
        let var_name = rule.var.trim();
        if var_name.is_empty() {
            return Err(error::scenario_failed(
                "变量提取规则的目标变量名不能为空",
                "extract rule destination variable name must not be empty",
            ));
        }

        let source = rule.source.trim().to_ascii_lowercase();
        match source.as_str() {
            "jsonpath" => {
                let doc_opt = cached_json.get_or_insert_with(|| response.body_json_or_parsed());
                if let Some(doc) = doc_opt.as_ref() {
                    if let JsonPathResult::Present(val) = eval_jsonpath(doc.as_ref(), &rule.expr)? {
                        extracted.insert(var_name.to_owned(), val.into_owned());
                    }
                } else {
                    // Still validate JSONPath syntax even when response has no valid JSON body.
                    let _ = eval_jsonpath(&Value::Null, &rule.expr)?;
                }
            }
            "header" => {
                let header_name = rule.expr.trim();
                if let Some(header_val) = lookup_case_insensitive(&response.headers, header_name) {
                    extracted.insert(var_name.to_owned(), Value::String(header_val.to_owned()));
                }
            }
            "regex" => {
                let re = compile_linear_regex(&rule.expr)?;
                if let Some(caps) = re.captures(&response.body_text) {
                    if let Some(m) = caps.get(1).or_else(|| caps.get(0)) {
                        extracted.insert(var_name.to_owned(), Value::String(m.as_str().to_owned()));
                    }
                }
            }
            "status" | "status_code" => {
                if let Some(code) = response.status_code {
                    extracted.insert(var_name.to_owned(), Value::Number(code.into()));
                } else if let Some(grpc) = response.grpc_status {
                    extracted.insert(var_name.to_owned(), Value::Number(grpc.into()));
                }
            }
            "grpc_status" => {
                if let Some(grpc) = response.grpc_status {
                    extracted.insert(var_name.to_owned(), Value::Number(grpc.into()));
                }
            }
            "body" => {
                extracted.insert(var_name.to_owned(), Value::String(response.body_text.clone()));
            }
            "latency_ms" => {
                if let Some(num) = serde_json::Number::from_f64(response.latency_ms) {
                    extracted.insert(var_name.to_owned(), Value::Number(num));
                }
            }
            other => {
                return Err(error::scenario_failed(
                    format!("不支持的变量提取来源 `{other}`"),
                    format!("unsupported extract source `{other}`"),
                ));
            }
        }
    }

    Ok(extracted)
}

/// Evaluates declarative [`AssertionSpec`] rules against a [`StepResponseView`].
///
/// Expected values containing `${...}` expressions are rendered with `engine` against
/// `template_ctx` before operator evaluation.
///
/// # Errors
///
/// Returns a [`BilingualError`] on unknown targets, invalid JSONPath expressions, template
/// evaluation errors, or invalid regular expressions.
pub fn evaluate_assertions(
    assertions: &[AssertionSpec],
    response: &StepResponseView,
    engine: &mut TemplateEngine,
    template_ctx: &Value,
) -> Result<Vec<AssertionOutcome>, BilingualError> {
    let mut outcomes = Vec::with_capacity(assertions.len());
    let mut cached_json: Option<Option<Cow<'_, Value>>> = None;

    for spec in assertions {
        let actual_res = resolve_assertion_target(response, &spec.target, &mut cached_json)?;
        let rendered_expected = match &spec.expected {
            Some(val) if json_contains_template_expr(val) => {
                Some(engine.render_json(val, template_ctx)?)
            }
            Some(val) => Some(val.clone()),
            None => None,
        };

        let mut diagnostics = MatchDiagnostics::default();
        let passed = evaluate_operator(
            &actual_res,
            spec.operator,
            rendered_expected.as_ref(),
            &mut diagnostics,
        );
        if let Some(err) = diagnostics.errors.into_iter().next() {
            return Err(err);
        }

        let actual_owned = actual_res.as_value().cloned();
        let (message_zh, message_en) = format_assertion_messages(
            &spec.target,
            spec.operator,
            passed,
            rendered_expected.as_ref(),
            actual_owned.as_ref(),
        );

        outcomes.push(AssertionOutcome {
            target: spec.target.clone(),
            operator: spec.operator,
            expected: rendered_expected,
            actual: actual_owned,
            passed,
            message_zh,
            message_en,
        });
    }

    Ok(outcomes)
}

fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn resolve_assertion_target<'a>(
    response: &'a StepResponseView,
    raw_target: &str,
    cached_json: &mut Option<Option<Cow<'a, Value>>>,
) -> Result<JsonPathResult<'static>, BilingualError> {
    let target = raw_target.trim();
    if target.is_empty() {
        return Err(error::assertion_failed(
            "断言目标不能为空",
            "assertion target must not be empty",
        ));
    }

    if let Some(expr) = strip_prefix_ignore_ascii_case(target, "jsonpath:") {
        return resolve_jsonpath_owned(response, expr.trim(), cached_json);
    }
    if target.starts_with('$') {
        return resolve_jsonpath_owned(response, target, cached_json);
    }
    if let Some(header_name) = strip_prefix_ignore_ascii_case(target, "header:") {
        let header_key = header_name.trim();
        if header_key.is_empty() {
            return Err(error::assertion_failed(
                "响应头断言目标缺少 Header 名称",
                "header assertion target is missing header name",
            ));
        }
        return Ok(lookup_case_insensitive(&response.headers, header_key)
            .map_or(JsonPathResult::Absent, |val| {
                JsonPathResult::Present(Cow::Owned(Value::String(val.to_owned())))
            }));
    }

    match target.to_ascii_lowercase().as_str() {
        "status" | "status_code" => Ok(response.status_code.map_or(
            JsonPathResult::Absent,
            |code| JsonPathResult::Present(Cow::Owned(Value::Number(code.into()))),
        )),
        "grpc_status" => Ok(response.grpc_status.map_or(
            JsonPathResult::Absent,
            |code| JsonPathResult::Present(Cow::Owned(Value::Number(code.into()))),
        )),
        "latency_ms" => Ok(serde_json::Number::from_f64(response.latency_ms).map_or(
            JsonPathResult::Absent,
            |num| JsonPathResult::Present(Cow::Owned(Value::Number(num))),
        )),
        "body" => {
            if response.body_text.is_empty() {
                if let Some(doc) = &response.body_json {
                    return Ok(JsonPathResult::Present(Cow::Owned(doc.clone())));
                }
            }
            Ok(JsonPathResult::Present(Cow::Owned(Value::String(
                response.body_text.clone(),
            ))))
        }
        other => Err(error::assertion_failed(
            format!("不支持的断言目标 `{other}`"),
            format!("unsupported assertion target `{other}`"),
        )),
    }
}

fn resolve_jsonpath_owned<'a>(
    response: &'a StepResponseView,
    expr: &str,
    cached_json: &mut Option<Option<Cow<'a, Value>>>,
) -> Result<JsonPathResult<'static>, BilingualError> {
    let doc_opt = cached_json.get_or_insert_with(|| response.body_json_or_parsed());
    if let Some(doc) = doc_opt.as_ref() {
        match eval_jsonpath(doc.as_ref(), expr)? {
            JsonPathResult::Present(val) => Ok(JsonPathResult::Present(Cow::Owned(val.into_owned()))),
            JsonPathResult::Absent => Ok(JsonPathResult::Absent),
        }
    } else {
        // Validate JSONPath syntax even when response body is absent or non-JSON.
        let _ = eval_jsonpath(&Value::Null, expr)?;
        Ok(JsonPathResult::Absent)
    }
}

fn json_contains_template_expr(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("${"),
        Value::Array(items) => items.iter().any(json_contains_template_expr),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains("${") || json_contains_template_expr(v)),
        _ => false,
    }
}

const fn operator_label(op: MatchOperator) -> &'static str {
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

fn format_opt_value_zh(val: Option<&Value>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "缺失".to_owned(),
    }
}

fn format_opt_value_en(val: Option<&Value>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "<absent>".to_owned(),
    }
}

fn format_assertion_messages(
    target: &str,
    operator: MatchOperator,
    passed: bool,
    expected: Option<&Value>,
    actual: Option<&Value>,
) -> (String, String) {
    let op_str = operator_label(operator);
    let actual_zh = format_opt_value_zh(actual);
    let actual_en = format_opt_value_en(actual);

    if passed {
        let zh = format!("断言通过：目标 `{target}` 满足 `{op_str}`（实际值：{actual_zh}）");
        let en = error::sanitize_ascii(&format!(
            "Assertion passed: target `{target}` satisfied `{op_str}` (actual: {actual_en})"
        ));
        (zh, en)
    } else {
        let expected_zh = format_opt_value_zh(expected);
        let expected_en = format_opt_value_en(expected);
        let zh = format!(
            "断言失败：目标 `{target}` 不满足 `{op_str}`（期望：{expected_zh}，实际：{actual_zh}）"
        );
        let en = error::sanitize_ascii(&format!(
            "Assertion failed: target `{target}` did not satisfy `{op_str}` (expected: {expected_en}, actual: {actual_en})"
        ));
        (zh, en)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_response() -> StepResponseView {
        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
        headers.insert("X-Trace-Id".to_owned(), "trace-9981".to_owned());
        let body = json!({
            "order_no": "ORD-2026-001",
            "amount": 199,
            "tags": ["vip", "fast"],
            "note": null,
            "customer": { "name": "张三" }
        });
        StepResponseView {
            status_code: Some(201),
            grpc_status: None,
            latency_ms: 12.5,
            headers,
            body_text: body.to_string(),
            body_json: Some(body),
        }
    }

    #[test]
    fn extract_rules_cover_jsonpath_header_regex_status_and_body() {
        let resp = sample_response();
        let rules = vec![
            ExtractRuleSpec {
                var: "order_no".to_owned(),
                source: "jsonpath".to_owned(),
                expr: "$.order_no".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "null_note".to_owned(),
                source: "JSONPATH".to_owned(),
                expr: "$.note".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "missing_field".to_owned(),
                source: "jsonpath".to_owned(),
                expr: "$.does_not_exist".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "trace".to_owned(),
                source: "header".to_owned(),
                expr: "x-trace-id".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "order_seq".to_owned(),
                source: "regex".to_owned(),
                expr: r"ORD-\d+-(\d+)".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "full_match".to_owned(),
                source: "regex".to_owned(),
                expr: r"ORD-\d+-\d+".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "http_status".to_owned(),
                source: "status".to_owned(),
                expr: String::new(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "raw_body".to_owned(),
                source: "body".to_owned(),
                expr: String::new(),
                target_set_slug: None,
            },
        ];

        let extracted = evaluate_extract_rules(&rules, &resp).expect("extract succeeds");
        assert_eq!(extracted.get("order_no"), Some(&json!("ORD-2026-001")));
        assert_eq!(extracted.get("null_note"), Some(&Value::Null));
        assert!(!extracted.contains_key("missing_field"));
        assert_eq!(extracted.get("trace"), Some(&json!("trace-9981")));
        assert_eq!(extracted.get("order_seq"), Some(&json!("001")));
        assert_eq!(extracted.get("full_match"), Some(&json!("ORD-2026-001")));
        assert_eq!(extracted.get("http_status"), Some(&json!(201)));
        assert_eq!(extracted.get("raw_body"), Some(&json!(resp.body_text)));
    }

    #[test]
    fn extract_rules_parse_body_text_when_body_json_is_none_and_fallback_grpc_status() {
        let resp = StepResponseView {
            status_code: None,
            grpc_status: Some(0),
            latency_ms: 4.0,
            headers: BTreeMap::new(),
            body_text: r#"{"ok":true,"count":7}"#.to_owned(),
            body_json: None,
        };
        let rules = vec![
            ExtractRuleSpec {
                var: "count".to_owned(),
                source: "jsonpath".to_owned(),
                expr: "$.count".to_owned(),
                target_set_slug: None,
            },
            ExtractRuleSpec {
                var: "code".to_owned(),
                source: "status".to_owned(),
                expr: String::new(),
                target_set_slug: None,
            },
        ];

        let extracted = evaluate_extract_rules(&rules, &resp).expect("extract fallback succeeds");
        assert_eq!(extracted.get("count"), Some(&json!(7)));
        assert_eq!(extracted.get("code"), Some(&json!(0)));
    }

    #[test]
    fn extract_rules_reject_unknown_source_invalid_regex_and_empty_var() {
        let resp = sample_response();

        let unknown = evaluate_extract_rules(
            &[ExtractRuleSpec {
                var: "x".to_owned(),
                source: "xpath".to_owned(),
                expr: "//a".to_owned(),
                target_set_slug: None,
            }],
            &resp,
        )
        .expect_err("unknown source must fail");
        assert_eq!(unknown.code, "runner.scenario_failed");
        assert!(unknown.en.is_ascii());
        assert!(!unknown.zh.is_ascii());

        let bad_regex = evaluate_extract_rules(
            &[ExtractRuleSpec {
                var: "x".to_owned(),
                source: "regex".to_owned(),
                expr: "[unclosed".to_owned(),
                target_set_slug: None,
            }],
            &resp,
        )
        .expect_err("invalid regex must fail");
        assert!(bad_regex.en.is_ascii());

        let empty_var = evaluate_extract_rules(
            &[ExtractRuleSpec {
                var: "   ".to_owned(),
                source: "status".to_owned(),
                expr: String::new(),
                target_set_slug: None,
            }],
            &resp,
        )
        .expect_err("empty var must fail");
        assert_eq!(empty_var.code, "runner.scenario_failed");
    }

    #[test]
    fn assertions_evaluate_all_operators_targets_templates_and_bilingual_messages() {
        let mut resp = sample_response();
        resp.grpc_status = Some(0);
        let mut engine = TemplateEngine::new();
        let ctx = json!({
            "vars": {
                "expected_status": 201,
                "expected_customer": "张三"
            }
        });

        let specs = vec![
            AssertionSpec {
                target: "status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("${vars.expected_status}")),
            },
            AssertionSpec {
                target: "grpc_status".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!(0)),
            },
            AssertionSpec {
                target: "latency_ms".to_owned(),
                operator: MatchOperator::NotEqual,
                expected: Some(json!(0)),
            },
            AssertionSpec {
                target: "header:content-type".to_owned(),
                operator: MatchOperator::Contains,
                expected: Some(json!("application/json")),
            },
            AssertionSpec {
                target: "jsonpath:$.tags".to_owned(),
                operator: MatchOperator::NotContains,
                expected: Some(json!("blocked")),
            },
            AssertionSpec {
                target: "$.order_no".to_owned(),
                operator: MatchOperator::Matches,
                expected: Some(json!(r"^ORD-\d{4}-\d{3}$")),
            },
            AssertionSpec {
                target: "jsonpath:$.note".to_owned(),
                operator: MatchOperator::Exists,
                expected: None,
            },
            AssertionSpec {
                target: "jsonpath:$.missing".to_owned(),
                operator: MatchOperator::Absent,
                expected: None,
            },
            AssertionSpec {
                target: "$.customer.name".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("${vars.expected_customer}")),
            },
            AssertionSpec {
                target: "body".to_owned(),
                operator: MatchOperator::Contains,
                expected: Some(json!("ORD-2026-001")),
            },
            // Intentional failure with non-ASCII actual/expected to prove pure ASCII en message
            AssertionSpec {
                target: "$.customer.name".to_owned(),
                operator: MatchOperator::EqualTo,
                expected: Some(json!("李四")),
            },
        ];

        let outcomes = evaluate_assertions(&specs, &resp, &mut engine, &ctx)
            .expect("assertions evaluate cleanly");
        assert_eq!(outcomes.len(), specs.len());
        for outcome in &outcomes[..specs.len() - 1] {
            assert!(
                outcome.passed,
                "expected `{}` ({:?}) to pass: {}",
                outcome.target, outcome.operator, outcome.message_en
            );
            assert!(outcome.message_en.is_ascii());
            assert!(!outcome.message_zh.is_ascii());
        }

        let failed = outcomes.last().expect("last outcome");
        assert!(!failed.passed);
        assert_eq!(failed.actual, Some(json!("张三")));
        assert_eq!(failed.expected, Some(json!("李四")));
        assert!(failed.message_en.is_ascii());
        assert!(!failed.message_zh.is_ascii());
    }

    #[test]
    fn assertions_reject_unknown_target_invalid_regex_and_invalid_jsonpath() {
        let resp = sample_response();
        let mut engine = TemplateEngine::new();
        let ctx = json!({});

        let unknown = evaluate_assertions(
            &[AssertionSpec {
                target: "cookie:sid".to_owned(),
                operator: MatchOperator::Exists,
                expected: None,
            }],
            &resp,
            &mut engine,
            &ctx,
        )
        .expect_err("unknown assertion target must error");
        assert_eq!(unknown.code, "runner.assertion_failed");
        assert!(unknown.en.is_ascii());

        let bad_regex = evaluate_assertions(
            &[AssertionSpec {
                target: "$.order_no".to_owned(),
                operator: MatchOperator::Matches,
                expected: Some(json!("[unclosed")),
            }],
            &resp,
            &mut engine,
            &ctx,
        )
        .expect_err("invalid regex must error");
        assert!(bad_regex.en.is_ascii());

        let bad_jp = evaluate_assertions(
            &[AssertionSpec {
                target: "jsonpath:$..broken".to_owned(),
                operator: MatchOperator::Exists,
                expected: None,
            }],
            &resp,
            &mut engine,
            &ctx,
        )
        .expect_err("invalid jsonpath must error");
        assert!(bad_jp.en.is_ascii());

        // Non-JSON body with valid JSONPath evaluates as Absent; invalid JSONPath still errors.
        let plain_resp = StepResponseView {
            status_code: Some(200),
            body_text: "plain text".to_owned(),
            ..StepResponseView::default()
        };
        let absent_ok = evaluate_assertions(
            &[AssertionSpec {
                target: "jsonpath:$.foo".to_owned(),
                operator: MatchOperator::Absent,
                expected: None,
            }],
            &plain_resp,
            &mut engine,
            &ctx,
        )
        .expect("non-JSON body with valid JSONPath evaluates absent");
        assert!(absent_ok[0].passed);
        assert_eq!(absent_ok[0].actual, None);

        let bad_jp_non_json = evaluate_assertions(
            &[AssertionSpec {
                target: "jsonpath:$..broken".to_owned(),
                operator: MatchOperator::Absent,
                expected: None,
            }],
            &plain_resp,
            &mut engine,
            &ctx,
        )
        .expect_err("invalid jsonpath on non-JSON body must still error");
        assert!(bad_jp_non_json.en.is_ascii());
    }
}
