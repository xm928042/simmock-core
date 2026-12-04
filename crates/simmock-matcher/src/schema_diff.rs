//! Structural contract diffing against compact schemas or reference JSON samples.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Category of structural discrepancy detected by [`schema_diff`] or [`schema_diff_samples`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SchemaDiffKind {
    /// Expected field or element was absent from the actual payload.
    MissingField,
    /// Actual JSON value type did not match the expected contract or sample type.
    TypeMismatch,
    /// Actual object contained a field not declared in the expected schema or sample.
    ExtraField,
}

/// Single structural discrepancy entry with JSONPath location and bilingual diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SchemaDiffEntry {
    /// JSONPath pointing to the discrepant field or element (for example `"$.amount"`).
    pub path: String,
    /// Discrepancy category.
    pub kind: SchemaDiffKind,
    /// Expected type or state description.
    pub expected: String,
    /// Observed type or state description.
    pub actual: String,
    /// Simplified Chinese explanation.
    pub message_zh: String,
    /// English explanation.
    pub message_en: String,
}

/// Configuration options controlling structural schema comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SchemaDiffOptions {
    /// Maximum recursion depth before comparison halts safely without stack overflow.
    pub max_depth: usize,
    /// Whether unexpected keys in actual objects are emitted as [`SchemaDiffKind::ExtraField`].
    pub report_extra_fields: bool,
}

impl Default for SchemaDiffOptions {
    fn default() -> Self {
        Self {
            max_depth: 32,
            report_extra_fields: false,
        }
    }
}

/// Aggregated result of comparing a payload against an expected schema or reference sample.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SchemaDiffReport {
    /// `true` when zero structural discrepancies were found.
    pub clean: bool,
    /// Total number of discrepancies (`diffs.len()`).
    pub diff_count: usize,
    /// Deterministic list of discrepancies found during traversal.
    pub diffs: Vec<SchemaDiffEntry>,
}

impl SchemaDiffReport {
    fn from_diffs(diffs: Vec<SchemaDiffEntry>) -> Self {
        Self {
            clean: diffs.is_empty(),
            diff_count: diffs.len(),
            diffs,
        }
    }
}

fn is_simple_ident(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

fn format_child_path(parent: &str, key: &str) -> String {
    if is_simple_ident(key) {
        format!("{parent}.{key}")
    } else {
        let escaped = key.replace('\\', "\\\\").replace('\'', "\\'");
        format!("{parent}['{escaped}']")
    }
}

const fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn describe_schema(schema: &Value) -> String {
    match schema {
        Value::String(ty) => ty.clone(),
        other => json_type_name(other).to_owned(),
    }
}

fn push_missing_field(
    diffs: &mut Vec<SchemaDiffEntry>,
    path: String,
    expected: String,
) {
    let message_zh = format!("路径 `{path}` 缺少期望字段（期望类型：`{expected}`）");
    let message_en = format!("Missing expected field at `{path}` (expected `{expected}`)");
    diffs.push(SchemaDiffEntry {
        path,
        kind: SchemaDiffKind::MissingField,
        expected,
        actual: "missing".to_owned(),
        message_zh,
        message_en,
    });
}

fn push_type_mismatch(
    diffs: &mut Vec<SchemaDiffEntry>,
    path: String,
    expected: String,
    actual: String,
) {
    let message_zh = format!("路径 `{path}` 类型不匹配：期望 `{expected}`，实际为 `{actual}`");
    let message_en = format!("Type mismatch at `{path}`: expected `{expected}`, got `{actual}`");
    diffs.push(SchemaDiffEntry {
        path,
        kind: SchemaDiffKind::TypeMismatch,
        expected,
        actual,
        message_zh,
        message_en,
    });
}

fn push_extra_field(diffs: &mut Vec<SchemaDiffEntry>, path: String, actual: String) {
    let message_zh = format!("路径 `{path}` 存在未声明的额外字段（实际类型：`{actual}`）");
    let message_en = format!("Unexpected extra field at `{path}` (actual `{actual}`)");
    diffs.push(SchemaDiffEntry {
        path,
        kind: SchemaDiffKind::ExtraField,
        expected: "absent".to_owned(),
        actual,
        message_zh,
        message_en,
    });
}

fn matches_compact_type(expected_type: &str, actual: &Value) -> bool {
    match expected_type.trim().to_ascii_lowercase().as_str() {
        "any" => true,
        "string" => actual.is_string(),
        "number" => actual.is_number(),
        "integer" => actual
            .as_number()
            .is_some_and(|n| n.is_i64() || n.is_u64()),
        "boolean" => actual.is_boolean(),
        "array" => actual.is_array(),
        "object" => actual.is_object(),
        "null" => actual.is_null(),
        _ => false,
    }
}

fn diff_schema_at(
    expected_schema: &Value,
    actual_payload: &Value,
    path: &str,
    options: &SchemaDiffOptions,
    depth: usize,
    diffs: &mut Vec<SchemaDiffEntry>,
) {
    if depth >= options.max_depth {
        return;
    }

    match expected_schema {
        Value::String(expected_type) => {
            if !matches_compact_type(expected_type, actual_payload) {
                push_type_mismatch(
                    diffs,
                    path.to_owned(),
                    expected_type.clone(),
                    json_type_name(actual_payload).to_owned(),
                );
            }
        }
        Value::Object(expected_map) => {
            let Some(actual_map) = actual_payload.as_object() else {
                push_type_mismatch(
                    diffs,
                    path.to_owned(),
                    "object".to_owned(),
                    json_type_name(actual_payload).to_owned(),
                );
                return;
            };

            let mut keys: BTreeSet<&str> = expected_map.keys().map(String::as_str).collect();
            if options.report_extra_fields {
                keys.extend(actual_map.keys().map(String::as_str));
            }

            for key in keys {
                let child_path = format_child_path(path, key);
                match (expected_map.get(key), actual_map.get(key)) {
                    (Some(exp_child), Some(act_child)) => {
                        diff_schema_at(exp_child, act_child, &child_path, options, depth + 1, diffs);
                    }
                    (Some(exp_child), None) => {
                        push_missing_field(diffs, child_path, describe_schema(exp_child));
                    }
                    (None, Some(act_child)) => {
                        push_extra_field(
                            diffs,
                            child_path,
                            json_type_name(act_child).to_owned(),
                        );
                    }
                    (None, None) => {}
                }
            }
        }
        Value::Array(expected_arr) => {
            let Some(actual_arr) = actual_payload.as_array() else {
                push_type_mismatch(
                    diffs,
                    path.to_owned(),
                    "array".to_owned(),
                    json_type_name(actual_payload).to_owned(),
                );
                return;
            };

            if expected_arr.is_empty() {
                return;
            }
            if expected_arr.len() == 1 {
                let proto = &expected_arr[0];
                for (idx, actual_item) in actual_arr.iter().enumerate() {
                    let item_path = format!("{path}[{idx}]");
                    diff_schema_at(proto, actual_item, &item_path, options, depth + 1, diffs);
                }
                return;
            }

            for (idx, exp_item) in expected_arr.iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                if let Some(actual_item) = actual_arr.get(idx) {
                    diff_schema_at(exp_item, actual_item, &item_path, options, depth + 1, diffs);
                } else {
                    push_missing_field(diffs, item_path, describe_schema(exp_item));
                }
            }
            if options.report_extra_fields {
                for (idx, actual_item) in actual_arr.iter().enumerate().skip(expected_arr.len()) {
                    push_extra_field(
                        diffs,
                        format!("{path}[{idx}]"),
                        json_type_name(actual_item).to_owned(),
                    );
                }
            }
        }
        other => {
            let expected_type = json_type_name(other);
            if !matches_compact_type(expected_type, actual_payload) {
                push_type_mismatch(
                    diffs,
                    path.to_owned(),
                    expected_type.to_owned(),
                    json_type_name(actual_payload).to_owned(),
                );
            }
        }
    }
}

fn sample_to_schema_at(sample: &Value, depth: usize, max_depth: usize) -> Value {
    if depth >= max_depth {
        return Value::String("any".to_owned());
    }

    match sample {
        Value::Null => Value::String("null".to_owned()),
        Value::Bool(_) => Value::String("boolean".to_owned()),
        Value::Number(_) => Value::String("number".to_owned()),
        Value::String(_) => Value::String("string".to_owned()),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Value::Array(Vec::new());
            }
            let first_schema = sample_to_schema_at(&arr[0], depth + 1, max_depth);
            let all_same = arr[1..]
                .iter()
                .all(|item| sample_to_schema_at(item, depth + 1, max_depth) == first_schema);
            if all_same {
                Value::Array(vec![first_schema])
            } else if arr.iter().all(Value::is_object) {
                Value::Array(vec![Value::String("object".to_owned())])
            } else {
                Value::Array(vec![Value::String("any".to_owned())])
            }
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), sample_to_schema_at(v, depth + 1, max_depth));
            }
            Value::Object(out)
        }
    }
}

/// Compares `actual_payload` against a compact `expected_schema` contract.
#[must_use]
pub fn schema_diff(
    expected_schema: &Value,
    actual_payload: &Value,
    options: &SchemaDiffOptions,
) -> SchemaDiffReport {
    let mut diffs = Vec::new();
    diff_schema_at(expected_schema, actual_payload, "$", options, 0, &mut diffs);
    SchemaDiffReport::from_diffs(diffs)
}

/// Compares two real JSON payloads (`expected_sample` vs `actual_sample`) structurally.
#[must_use]
pub fn schema_diff_samples(
    expected_sample: &Value,
    actual_sample: &Value,
    options: &SchemaDiffOptions,
) -> SchemaDiffReport {
    let inferred_schema = sample_to_schema_at(expected_sample, 0, options.max_depth);
    schema_diff(&inferred_schema, actual_sample, options)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn schema_diff_detects_type_mismatch_and_missing_field_deterministically() {
        let expected_schema = json!({
            "order_no": "string",
            "amount": "number",
            "currency": "string"
        });
        let actual_payload = json!({
            "order_no": "ORD-1",
            "amount": "99.5"
        });

        let report = schema_diff(&expected_schema, &actual_payload, &SchemaDiffOptions::default());
        assert!(!report.clean);
        assert_eq!(report.diff_count, 2);
        assert_eq!(
            report.diffs.iter().map(|d| d.kind).collect::<Vec<_>>(),
            vec![SchemaDiffKind::TypeMismatch, SchemaDiffKind::MissingField]
        );
        assert_eq!(report.diffs[0].path, "$.amount");
        assert_eq!(report.diffs[1].path, "$.currency");
        for entry in &report.diffs {
            assert!(!entry.message_zh.trim().is_empty());
            assert!(!entry.message_en.trim().is_empty());
        }
    }

    #[test]
    fn schema_diff_returns_clean_for_matching_compact_contract() {
        let expected_schema = json!({
            "ok": "boolean",
            "code": "number",
            "count": "integer",
            "meta": "object",
            "tags": ["string"],
            "empty_arr": [],
            "opt": "any",
            "nothing": "null"
        });
        let actual_payload = json!({
            "ok": true,
            "code": 0,
            "count": 42,
            "meta": { "a": 1 },
            "tags": ["x", "y"],
            "empty_arr": [1, "z"],
            "opt": { "nested": true },
            "nothing": null
        });

        let report = schema_diff(&expected_schema, &actual_payload, &SchemaDiffOptions::default());
        assert!(report.clean);
        assert_eq!(report.diff_count, 0);
        assert!(report.diffs.is_empty());
    }

    #[test]
    fn schema_diff_validates_nested_array_prototypes_and_integer_vs_float() {
        let expected_schema = json!({
            "items": [
                {
                    "id": "integer",
                    "price": "number"
                }
            ]
        });
        let actual_payload = json!({
            "items": [
                { "id": 1, "price": 9.5 },
                { "id": 2.5, "price": "bad" }
            ]
        });

        let report = schema_diff(&expected_schema, &actual_payload, &SchemaDiffOptions::default());
        assert!(!report.clean);
        assert_eq!(report.diff_count, 2);
        assert_eq!(report.diffs[0].path, "$.items[1].id");
        assert_eq!(report.diffs[0].kind, SchemaDiffKind::TypeMismatch);
        assert_eq!(report.diffs[1].path, "$.items[1].price");
        assert_eq!(report.diffs[1].kind, SchemaDiffKind::TypeMismatch);
    }

    #[test]
    fn schema_diff_respects_report_extra_fields_option() {
        let expected_schema = json!({ "id": "integer" });
        let actual_payload = json!({ "id": 1, "extra": "surprise" });

        let default_report =
            schema_diff(&expected_schema, &actual_payload, &SchemaDiffOptions::default());
        assert!(default_report.clean);
        assert_eq!(default_report.diff_count, 0);

        let strict_opts = SchemaDiffOptions {
            report_extra_fields: true,
            ..SchemaDiffOptions::default()
        };
        let strict_report = schema_diff(&expected_schema, &actual_payload, &strict_opts);
        assert!(!strict_report.clean);
        assert_eq!(strict_report.diff_count, 1);
        assert_eq!(strict_report.diffs[0].kind, SchemaDiffKind::ExtraField);
        assert_eq!(strict_report.diffs[0].path, "$.extra");
    }

    #[test]
    fn schema_diff_samples_compares_nested_objects_and_arrays() {
        let expected_sample = json!({
            "user": { "id": 1, "name": "alice" },
            "amount": 10,
            "tags": ["vip", "cn"]
        });
        let compatible_sample = json!({
            "user": { "id": 2, "name": "bob" },
            "amount": 10.5,
            "tags": ["new"]
        });
        let clean_report = schema_diff_samples(
            &expected_sample,
            &compatible_sample,
            &SchemaDiffOptions::default(),
        );
        assert!(clean_report.clean);
        assert_eq!(clean_report.diff_count, 0);

        let drifted_sample = json!({
            "user": { "id": "2" },
            "amount": 10.5,
            "tags": [123],
            "extra": true
        });
        let strict_opts = SchemaDiffOptions {
            report_extra_fields: true,
            ..SchemaDiffOptions::default()
        };
        let drifted_report = schema_diff_samples(&expected_sample, &drifted_sample, &strict_opts);
        assert!(!drifted_report.clean);
        assert_eq!(drifted_report.diff_count, 4);
        assert_eq!(
            drifted_report
                .diffs
                .iter()
                .map(|d| (d.path.as_str(), d.kind))
                .collect::<Vec<_>>(),
            vec![
                ("$.extra", SchemaDiffKind::ExtraField),
                ("$.tags[0]", SchemaDiffKind::TypeMismatch),
                ("$.user.id", SchemaDiffKind::TypeMismatch),
                ("$.user.name", SchemaDiffKind::MissingField),
            ]
        );
    }

    #[test]
    fn schema_diff_and_samples_terminate_safely_at_max_depth() {
        let mut schema = json!({ "leaf": "string" });
        let mut actual = json!({ "leaf": 123 });
        for _ in 0..80 {
            schema = json!({ "nested": schema });
            actual = json!({ "nested": actual });
        }

        let opts = SchemaDiffOptions {
            max_depth: 5,
            ..SchemaDiffOptions::default()
        };
        let report = schema_diff(&schema, &actual, &opts);
        assert!(report.clean);

        let sample_report = schema_diff_samples(&schema, &actual, &opts);
        assert!(sample_report.clean);
    }
}
