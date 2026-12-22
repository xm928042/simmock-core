//! Bilingual matcher error constructors and the shared bounded linear-time regex compiler.

use simmock_template::BilingualError;

/// Upper bound (1 MiB) applied to both the compiled program size and the lazy DFA cache.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Creates a `"matcher.invalid_regex"` error for an unparsable or oversized pattern.
#[must_use]
pub fn invalid_regex(pattern: &str, detail: &str) -> BilingualError {
    BilingualError::new(
        "matcher.invalid_regex",
        format!("正则表达式 `{pattern}` 非法或超出 1 MiB 编译上限：{detail}"),
        format!(
            "Regex pattern `{pattern}` is invalid or exceeds the 1 MiB compile limit: {detail}"
        ),
    )
}

/// Creates a `"matcher.invalid_jsonpath"` error for an unsupported JSONPath expression.
#[must_use]
pub fn invalid_jsonpath(expr: &str, detail: &str) -> BilingualError {
    BilingualError::new(
        "matcher.invalid_jsonpath",
        format!("JSONPath 表达式 `{expr}` 非法：{detail}"),
        format!("JSONPath expression `{expr}` is invalid: {detail}"),
    )
}

/// Creates a `"matcher.invalid_route"` error for a malformed route declaration.
#[must_use]
pub fn invalid_route(key: &str, detail: &str) -> BilingualError {
    BilingualError::new(
        "matcher.invalid_route",
        format!("路由声明 `{key}` 非法：{detail}"),
        format!("Route declaration `{key}` is invalid: {detail}"),
    )
}

/// Creates a `"matcher.template_eval_failed"` error for dynamic expectation rendering failures.
#[must_use]
pub fn template_eval_failed(detail: &str) -> BilingualError {
    BilingualError::new(
        "matcher.template_eval_failed",
        format!("匹配期望值模板求值失败：{detail}"),
        format!("Failed to evaluate matcher expectation template: {detail}"),
    )
}

/// Compiles `pattern` with bounded program/DFA sizes so evaluation stays linear-time (ReDoS-immune).
///
/// # Errors
///
/// Returns `matcher.invalid_regex` when the pattern is syntactically invalid or exceeds the size limits.
pub fn compile_linear_regex(pattern: &str) -> Result<regex::Regex, BilingualError> {
    compile_linear_regex_opts(pattern, false)
}

/// Compiles `pattern` with bounded program/DFA sizes and optional Unicode case-insensitive matching.
///
/// # Errors
///
/// Returns `matcher.invalid_regex` when the pattern is syntactically invalid or exceeds the size limits.
pub fn compile_linear_regex_opts(
    pattern: &str,
    case_insensitive: bool,
) -> Result<regex::Regex, BilingualError> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|err| invalid_regex(pattern, &err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_bilingual(err: &BilingualError, code: &str) {
        assert_eq!(err.code, code);
        assert!(!err.zh.trim().is_empty(), "zh message must be non-empty");
        assert!(!err.en.trim().is_empty(), "en message must be non-empty");
    }

    #[test]
    fn constructors_emit_stable_codes_and_bilingual_messages() {
        let err = invalid_regex("^ORD-[0-9", "unclosed class");
        assert_bilingual(&err, "matcher.invalid_regex");
        assert!(err.en.contains("^ORD-[0-9"));
        assert!(err.zh.contains("unclosed class"));

        let err = invalid_jsonpath("$..[", "bad bracket");
        assert_bilingual(&err, "matcher.invalid_jsonpath");
        assert!(err.en.contains("$..["));

        let err = invalid_route("GET:", "empty pattern");
        assert_bilingual(&err, "matcher.invalid_route");
        assert!(err.en.contains("GET:"));

        let err = template_eval_failed("undefined vars.token");
        assert_bilingual(&err, "matcher.template_eval_failed");
        assert!(err.en.contains("undefined vars.token"));
    }

    #[test]
    fn compile_linear_regex_accepts_valid_pattern() {
        let re = compile_linear_regex("^/items/[0-9]+$").expect("valid regex");
        assert!(re.is_match("/items/42"));
        assert!(!re.is_match("/items/abc"));
    }

    #[test]
    fn compile_linear_regex_rejects_invalid_syntax_without_panic() {
        let err = compile_linear_regex("^ORD-[0-9").expect_err("invalid regex");
        assert_bilingual(&err, "matcher.invalid_regex");
    }

    #[test]
    fn compile_linear_regex_rejects_oversized_program() {
        let err = compile_linear_regex(r"(?:\w{1000}){1000}").expect_err("oversized regex");
        assert_bilingual(&err, "matcher.invalid_regex");
    }

    #[test]
    fn compile_linear_regex_is_redos_immune() {
        let re = compile_linear_regex("(a+)+$").expect("valid regex");
        let input = format!("{}!", "a".repeat(10_000));
        let started = std::time::Instant::now();
        let matched = re.is_match(&input);
        let elapsed = started.elapsed();
        // `$` anchors at end; `(a+)+$` cannot match because the input ends with `!`.
        assert!(!matched);
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "ReDoS evaluation took {elapsed:?}"
        );
    }
}
