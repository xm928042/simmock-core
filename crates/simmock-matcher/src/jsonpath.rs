//! Lightweight pure-Rust JSONPath subset evaluator distinguishing `Present(Null)` from `Absent`.

use std::borrow::Cow;

use serde_json::Value;
use simmock_template::BilingualError;

use crate::error::invalid_jsonpath;

/// Result of evaluating a JSONPath expression against a JSON document.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonPathResult<'a> {
    /// Target path exists in the document (including when its value is `Value::Null`).
    Present(Cow<'a, Value>),
    /// Target path does not exist (missing key, out-of-bounds index, or non-array wildcard target).
    Absent,
}

impl<'a> JsonPathResult<'a> {
    /// Returns `true` if the path resolved to a present value (including `null`).
    #[must_use]
    pub const fn is_present(&self) -> bool {
        matches!(self, Self::Present(_))
    }

    /// Returns `true` if the path is absent.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    /// Returns a reference to the resolved JSON value when present.
    #[must_use]
    pub fn as_value(&self) -> Option<&Value> {
        match self {
            Self::Present(val) => Some(val.as_ref()),
            Self::Absent => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Key(String),
    Index(usize),
    Wildcard,
}

fn is_bare_key_char(ch: char) -> bool {
    !ch.is_whitespace() && !matches!(ch, '.' | '[' | ']' | '$' | '*' | '\'' | '"' | '\\')
}

fn parse_quoted_key<'a>(
    expr: &str,
    after_open_quote: &'a str,
    quote: char,
) -> Result<(String, &'a str), BilingualError> {
    let mut key = String::new();
    let mut escaped = false;
    for (idx, ch) in after_open_quote.char_indices() {
        if escaped {
            key.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Ok((key, &after_open_quote[idx + ch.len_utf8()..]));
        }
        key.push(ch);
    }
    Err(invalid_jsonpath(
        expr,
        "unclosed quoted key in bracket selector",
    ))
}

fn parse_jsonpath(expr: &str) -> Result<Vec<PathSegment>, BilingualError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(invalid_jsonpath(expr, "expression must not be empty"));
    }

    if !trimmed.starts_with('$') {
        if trimmed.chars().all(is_bare_key_char) {
            return Ok(vec![PathSegment::Key(trimmed.to_owned())]);
        }
        return Err(invalid_jsonpath(
            expr,
            "JSONPath expression must start with `$` or be a bare field name",
        ));
    }

    let mut segments = Vec::new();
    let mut rest = &trimmed[1..];

    while !rest.is_empty() {
        if let Some(after_dot) = rest.strip_prefix('.') {
            if after_dot.is_empty() {
                return Err(invalid_jsonpath(expr, "trailing `.` in JSONPath"));
            }
            if after_dot.starts_with('.') {
                return Err(invalid_jsonpath(
                    expr,
                    "recursive descent `..` is not supported",
                ));
            }
            if after_dot.starts_with('[') {
                return Err(invalid_jsonpath(
                    expr,
                    "unexpected `[` immediately after `.`",
                ));
            }

            let mut end = after_dot.len();
            for (idx, ch) in after_dot.char_indices() {
                if ch == '.' || ch == '[' {
                    end = idx;
                    break;
                }
                if !is_bare_key_char(ch) {
                    return Err(invalid_jsonpath(
                        expr,
                        &format!("invalid character `{ch}` in dot property name"),
                    ));
                }
            }
            let ident = &after_dot[..end];
            if ident.is_empty() {
                return Err(invalid_jsonpath(expr, "empty property name after `.`"));
            }
            segments.push(PathSegment::Key(ident.to_owned()));
            rest = &after_dot[end..];
        } else if let Some(after_open) = rest.strip_prefix('[') {
            let inner = after_open.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if let Some(after_quote) = inner.strip_prefix('\'') {
                let (key, after_key) = parse_quoted_key(expr, after_quote, '\'')?;
                let after_ws = after_key.trim_start_matches(|c: char| c.is_ascii_whitespace());
                let Some(after_close) = after_ws.strip_prefix(']') else {
                    return Err(invalid_jsonpath(expr, "expected `]` after quoted key"));
                };
                segments.push(PathSegment::Key(key));
                rest = after_close;
            } else if let Some(after_quote) = inner.strip_prefix('"') {
                let (key, after_key) = parse_quoted_key(expr, after_quote, '"')?;
                let after_ws = after_key.trim_start_matches(|c: char| c.is_ascii_whitespace());
                let Some(after_close) = after_ws.strip_prefix(']') else {
                    return Err(invalid_jsonpath(expr, "expected `]` after quoted key"));
                };
                segments.push(PathSegment::Key(key));
                rest = after_close;
            } else if let Some(after_star) = inner.strip_prefix('*') {
                let after_ws = after_star.trim_start_matches(|c: char| c.is_ascii_whitespace());
                let Some(after_close) = after_ws.strip_prefix(']') else {
                    return Err(invalid_jsonpath(expr, "expected `]` after wildcard `*`"));
                };
                segments.push(PathSegment::Wildcard);
                rest = after_close;
            } else {
                let digit_end = inner
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(inner.len());
                let digits = &inner[..digit_end];
                if digits.is_empty() {
                    return Err(invalid_jsonpath(
                        expr,
                        "expected non-negative array index, `*`, or quoted key inside `[...]`",
                    ));
                }
                let index: usize = digits.parse().map_err(|_| {
                    invalid_jsonpath(expr, &format!("array index `{digits}` out of range"))
                })?;
                let after_ws =
                    inner[digit_end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
                let Some(after_close) = after_ws.strip_prefix(']') else {
                    return Err(invalid_jsonpath(expr, "expected `]` after array index"));
                };
                segments.push(PathSegment::Index(index));
                rest = after_close;
            }
        } else {
            return Err(invalid_jsonpath(
                expr,
                &format!("expected `.` or `[` before `{rest}`"),
            ));
        }
    }

    Ok(segments)
}

pub(crate) fn validate_jsonpath(expr: &str) -> Result<(), BilingualError> {
    parse_jsonpath(expr).map(|_| ())
}

fn eval_segments<'a>(current: &'a Value, segments: &[PathSegment]) -> JsonPathResult<'a> {
    let mut node = current;
    for (idx, seg) in segments.iter().enumerate() {
        match seg {
            PathSegment::Key(key) => {
                let Value::Object(map) = node else {
                    return JsonPathResult::Absent;
                };
                let Some(next) = map.get(key) else {
                    return JsonPathResult::Absent;
                };
                node = next;
            }
            PathSegment::Index(arr_idx) => {
                let Value::Array(items) = node else {
                    return JsonPathResult::Absent;
                };
                let Some(next) = items.get(*arr_idx) else {
                    return JsonPathResult::Absent;
                };
                node = next;
            }
            PathSegment::Wildcard => {
                let Value::Array(items) = node else {
                    return JsonPathResult::Absent;
                };
                let rest = &segments[idx + 1..];
                let mut collected = Vec::with_capacity(items.len());
                for item in items {
                    if let JsonPathResult::Present(val) = eval_segments(item, rest) {
                        collected.push(val.into_owned());
                    }
                }
                return JsonPathResult::Present(Cow::Owned(Value::Array(collected)));
            }
        }
    }
    JsonPathResult::Present(Cow::Borrowed(node))
}

/// Evaluates a JSONPath subset expression against `root`.
///
/// Supports `$`, `$.a.b`, `$['k']`, `$["k"]`, `$[0]`, `$.items[*].id`, `$.items[*]`,
/// and bare root key fallback (e.g. `"currency"`). Strictly distinguishes
/// `JsonPathResult::Present(Cow::Borrowed(&Value::Null))` from `JsonPathResult::Absent`.
///
/// # Errors
///
/// Returns `matcher.invalid_jsonpath` when `expr` is syntactically invalid.
pub fn eval_jsonpath<'a>(
    root: &'a Value,
    expr: &str,
) -> Result<JsonPathResult<'a>, BilingualError> {
    let segments = parse_jsonpath(expr)?;
    Ok(eval_segments(root, &segments))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn root_dollar_returns_present_root() {
        let doc = json!({"a": 1});
        assert_eq!(
            eval_jsonpath(&doc, "$").expect("eval $"),
            JsonPathResult::Present(Cow::Borrowed(&doc))
        );
    }

    #[test]
    fn present_null_is_distinct_from_absent() {
        let doc = json!({"a": null});
        let a = eval_jsonpath(&doc, "$.a").expect("eval $.a");
        assert!(a.is_present());
        assert!(!a.is_absent());
        assert_eq!(a.as_value(), Some(&Value::Null));

        let b = eval_jsonpath(&doc, "$.b").expect("eval $.b");
        assert!(b.is_absent());
        assert!(!b.is_present());
        assert_eq!(b.as_value(), None);
    }

    #[test]
    fn nested_dot_index_quoted_keys_and_bare_fallback() {
        let doc = json!({
            "currency": "CNY",
            "a": {
                "b": [
                    {"c.d": "zero"},
                    {"c.d": "one", "x'y": 42}
                ]
            },
            "k": "single-quoted",
            "k2": "double-quoted",
            "中文": "ok"
        });

        assert_eq!(
            eval_jsonpath(&doc, "$.a.b[1]['c.d']")
                .expect("nested")
                .as_value(),
            Some(&json!("one"))
        );
        assert_eq!(
            eval_jsonpath(&doc, r#"$.a.b[1]['x\'y']"#)
                .expect("escaped quote")
                .as_value(),
            Some(&json!(42))
        );
        assert_eq!(
            eval_jsonpath(&doc, "$['k']")
                .expect("single quote")
                .as_value(),
            Some(&json!("single-quoted"))
        );
        assert_eq!(
            eval_jsonpath(&doc, r#"$["k2"]"#)
                .expect("double quote")
                .as_value(),
            Some(&json!("double-quoted"))
        );
        assert_eq!(
            eval_jsonpath(&doc, "$.中文")
                .expect("utf8 dot key")
                .as_value(),
            Some(&json!("ok"))
        );
        assert_eq!(
            eval_jsonpath(&doc, "$[0]").expect("index on object"),
            JsonPathResult::Absent
        );
        assert_eq!(
            eval_jsonpath(&doc, "currency")
                .expect("bare root key")
                .as_value(),
            Some(&json!("CNY"))
        );

        let arr = json!([{"id": 10}, {"id": 20}]);
        assert_eq!(
            eval_jsonpath(&arr, "$[0].id")
                .expect("root array index")
                .as_value(),
            Some(&json!(10))
        );
        assert_eq!(
            eval_jsonpath(&arr, "$[9]").expect("out of bounds"),
            JsonPathResult::Absent
        );
    }

    #[test]
    fn wildcard_collects_elements_and_handles_empty_or_non_array() {
        let doc = json!({
            "items": [
                {"id": 1, "name": "a"},
                {"name": "missing-id"},
                {"id": null},
                {"id": 3}
            ],
            "empty": [],
            "obj": {"id": 9}
        });

        assert_eq!(
            eval_jsonpath(&doc, "$.items[*].id")
                .expect("wildcard field")
                .as_value(),
            Some(&json!([1, null, 3]))
        );
        assert_eq!(
            eval_jsonpath(&doc, "$.empty[*]")
                .expect("empty wildcard")
                .as_value(),
            Some(&json!([]))
        );
        assert_eq!(
            eval_jsonpath(&doc, "$.empty[*].id")
                .expect("empty nested wildcard")
                .as_value(),
            Some(&json!([]))
        );
        assert_eq!(
            eval_jsonpath(&doc, "$.missing[*]").expect("missing wildcard"),
            JsonPathResult::Absent
        );
        assert_eq!(
            eval_jsonpath(&doc, "$.obj[*]").expect("non-array wildcard"),
            JsonPathResult::Absent
        );
    }

    #[test]
    fn invalid_jsonpath_expressions_are_rejected() {
        let doc = json!({"a": 1});
        for bad in [
            "",
            "   ",
            "$..[",
            "$..a",
            "$.a.",
            "$.",
            "$['unclosed",
            r#"$["unclosed"#,
            "$[]",
            "$[-1]",
            "$[abc]",
            "$[0",
            "$foo",
            ".a",
            "[0]",
            "$.[0]",
            "a b",
            "$['a']extra",
        ] {
            let err = eval_jsonpath(&doc, bad).expect_err(&format!("expected error for `{bad}`"));
            assert_eq!(err.code, "matcher.invalid_jsonpath", "bad expr: {bad}");
            assert!(!err.zh.is_empty());
            assert!(!err.en.is_empty());
        }
    }
}
